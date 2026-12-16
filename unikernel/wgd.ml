module SBytes = Slice_bytes

module Events = struct
  type t =
    { queue : event Queue.t
    ; mutable waiter : unit Miou.Computation.t option }
  and event =
    [ `Out of Zostera.Addr.t * int * string
    | `In of SBytes.t
    | `Tick ]

  let create () = { queue= Queue.create (); waiter= None }
  let length t = Queue.length t.queue
  let _MAX_EVENTS = 1014

  let push t ev =
    if Queue.length t.queue < _MAX_EVENTS
    then Queue.push ev t.queue
    else Logs.warn (fun m -> m "Too many events, drop one");
    match t.waiter with
    | None -> ()
    | Some computation ->
      t.waiter <- None;
      ignore (Miou.Computation.try_return computation ())

  let rec pop t =
    match Queue.take_opt t.queue with
    | Some ev -> ev
    | None ->
      let computation = Miou.Computation.create () in
      t.waiter <- Some computation;
      Miou.Computation.await_exn computation;
      pop t
end

let checksum buf ~off ~len =
  let sum = ref 0 in
  for i = 0 to len - 1 do
    let v = Bytes.get_uint8 buf (off + i) in
    sum := !sum + if i land 1 = 0 then v lsl 8 else v
  done;
  while !sum > 0xffff do sum := (!sum land 0xffff) + (!sum lsr 16) done;
  lnot !sum land 0xffff

let too_big buf ~src ~mtu =
  let ihl = (Bytes.get_uint8 buf 0 land 0x0f) * 4 in
  let quoted = Int.min (Bytes.get_uint16_be buf 2) (ihl + 8) in
  let len = 20 + 8 + quoted in
  let pkt = Bytes.make len '\000' in
  Bytes.set_uint8 pkt 0 0x45;
  Bytes.set_uint16_be pkt 2 len;
  Bytes.set_uint8 pkt 8 64;
  Bytes.set_uint8 pkt 9 1;
  Bytes.set_int32_be pkt 12 (Ipaddr.V4.to_int32 src);
  Bytes.blit buf 12 pkt 16 4;
  Bytes.set_uint8 pkt 20 3;
  Bytes.set_uint8 pkt 21 4;
  Bytes.set_uint16_be pkt 26 mtu;
  Bytes.blit buf 0 pkt 28 quoted;
  Bytes.set_uint16_be pkt 22 (checksum pkt ~off:20 ~len:(8 + quoted));
  Bytes.set_uint16_be pkt 10 (checksum pkt ~off:0 ~len:20);
  pkt

let too_big6 buf ~len ~src ~mtu =
  let quoted = Int.min len (1280 - 48) in
  let plen = 8 + quoted in
  let pkt = Bytes.make (40 + plen) '\000' in
  Bytes.blit_string (Ipaddr.V6.to_octets src) 0 pkt 8 16;
  Bytes.blit buf 8 pkt 24 16;
  (* pseudo-header *)
  Bytes.set_int32_be pkt 0 (Int32.of_int plen);
  Bytes.set_int32_be pkt 4 58l;
  Bytes.set_uint8 pkt 40 2;
  Bytes.set_int32_be pkt 44 (Int32.of_int mtu);
  Bytes.blit buf 0 pkt 48 quoted;
  (* checksum *)
  Bytes.set_uint16_be pkt 42 (checksum pkt ~off:0 ~len:(40 + plen));
  (* real IPv6 header *)
  Bytes.set_int32_be pkt 0 0x60000000l;
  Bytes.set_uint16_be pkt 4 plen;
  Bytes.set_uint8 pkt 6 58;
  Bytes.set_uint8 pkt 7 64;
  pkt

let events = Events.create ()

type state =
  { cfg : Wgd_cli.cfg
  ; bruit : Bruit.t
  ; outer : Outer.t
  ; inner : Inner.t
  ; gateway : Ipaddr.V4.t option
  ; gateway6 : Ipaddr.V6.t option
  ; peers : (string, Wgd_cli.peer) Hashtbl.t
  ; rx : bytes }

let key public = Zostera.octets_of_public public

let allowed peer ipaddr = List.exists (Ipaddr.Prefix.mem ipaddr) peer.Wgd_cli.allowed

let route state dst =
  let fn acc peer =
    let fn acc prefix =
      if Ipaddr.Prefix.mem dst prefix
      then match acc with
        | Some (bits, _) when bits >= Ipaddr.Prefix.bits prefix -> acc
        | _ -> Some (Ipaddr.Prefix.bits prefix, peer)
      else acc in
    List.fold_left fn acc peer.Wgd_cli.allowed in
  List.fold_left fn None state.cfg.peers |> Option.map snd

let v4 x = Ipaddr.V4 x
let v6 x = Ipaddr.V6 x

let next_hop state dst = match dst, state.inner.Inner.cidrv6 with
  | Ipaddr.V4 dst, _ ->
    if Ipaddr.V4.Prefix.mem dst state.inner.Inner.cidr
    then Some (Ipaddr.V4 dst) else Option.map v4 state.gateway
  | Ipaddr.V6 dst, Some cidr ->
    if Ipaddr.V6.Prefix.mem dst cidr
    then Some (Ipaddr.V6 dst) else Option.map v6 state.gateway6
  | Ipaddr.V6 _, _ -> None

let to_private state pkt =
  let { Slice.buf; off; _ } = pkt in
  match Nat.decode ~off (Bytes.unsafe_to_string buf) with
  | Error _ -> ()
  | Ok ({ Nat.dst; _ } as hdr) ->
    begin match next_hop state hdr.Nat.dst with
    | Some (Ipaddr.V4 hop) -> Inner.sendv4 state.inner hop pkt
    | Some (Ipaddr.V6 hop) -> Inner.sendv6 state.inner hop pkt
    | None -> Logs.debug (fun m -> m "No route to %a" Ipaddr.pp dst) end

let forwardable { Nat.src; dst; _ } =
  let fn = function
    | Ipaddr.V4 _ -> true
    | Ipaddr.V6 ipv6 ->
      not (Ipaddr.V6.is_multicast ipv6 || Ipaddr.V6.Prefix.(mem ipv6 link)) in
  fn src && fn dst

let decr_hop_limit { Nat.dst; _ } buf ~off = match dst with
  | Ipaddr.V4 _ -> true
  | Ipaddr.V6 _ ->
    let hlim = Bytes.get_uint8 buf (off + 7) in
    if hlim > 1 then Bytes.set_uint8 buf (off + 7) (hlim - 1);
    hlim > 1

let string_of_slice { Slice.buf; off; len } =
  let padded = (len + 15) land (lnot 15) in
  if off = 0 && (Bytes.length buf = len || Bytes.length buf = padded)
  then Bytes.unsafe_to_string buf
  else Bytes.sub_string buf off len

let rec run state ~timestamp ~now actions =
  let fn = function
    | `Send (dst, ds, pkt) ->
      Outer.send state.outer ~src_port:state.cfg.port dst ~ds pkt
    | `Deliver (public, buf, len) -> deliver state ~timestamp ~now public buf len
    | `Drop _ -> Logs.debug (fun m -> m "A staged packet was dropped")
    | `Error err -> Logs.warn (fun m -> m "%a" Zostera.pp_error err) in
  List.iter fn actions

and to_peer state ~timestamp ~now peer pkt =
  let write slice  =
    let data = string_of_slice slice in
    match Bruit.write state.bruit ~timestamp ~now peer.Wgd_cli.public data with
    | Ok actions -> run state ~timestamp ~now actions
    | Error err -> Logs.warn (fun m -> m "%a" Zostera.pp_error err) in
  if SBytes.get_uint8 pkt 0 lsr 4 = 6 then write pkt
  else List.iter write (Nat.fragment pkt ~mtu:state.cfg.mtu)

and deliver state ~timestamp ~now public buf len =
  match Hashtbl.find_opt state.peers (key public) with
  | None -> Logs.warn (fun m -> m "Packet from an unknown peer")
  | Some peer ->
    match Nat.decode (Bytes.unsafe_to_string buf) with
    | Error _ -> Logs.debug (fun m -> m "Invalid packet from the tunnel")
    | Ok hdr when not (forwardable hdr) ->
      Logs.debug (fun m -> m "Packet not forwardable")
    | Ok hdr when not (decr_hop_limit hdr buf ~off:0) ->
      Logs.debug (fun m -> m "Hop limit exceeded")
    | Ok hdr when hdr.Nat.len > len -> Logs.warn (fun m -> m "Dishonest packet size from the tunnel")
    | Ok hdr when not (allowed peer hdr.Nat.src) ->
      Logs.warn (fun m -> m "Packet from %a is not allowed by the peer" Ipaddr.pp hdr.Nat.src)
    | Ok hdr ->
      match route state hdr.Nat.dst with
      | Some peer' when peer' == peer ->
        Logs.debug (fun m -> m "Drop a packet which goes back to its peer")
      | Some peer' ->
        let pkt = Bytes.sub buf 0 hdr.Nat.len in
        to_peer state ~timestamp ~now peer' (SBytes.make pkt)
      | None -> to_private state (SBytes.make buf ~off:0 ~len:hdr.Nat.len)

let forward state ~timestamp ~now slice =
  let address = Ipaddr.V4.Prefix.address state.inner.Inner.cidr in
  let { Slice.buf; off; len; } = slice in
  match Nat.decode ~off (Bytes.unsafe_to_string buf) with
  | Error _ -> Logs.debug (fun m -> m "Invalid packet from the private network")
  | Ok hdr when hdr.Nat.len > len -> Logs.debug (fun m -> m "Truncated packet from the private network")
  | Ok hdr when not (forwardable hdr) -> Logs.debug (fun m -> m "Packet not forwardable")
  | Ok hdr when not (decr_hop_limit hdr buf ~off) -> Logs.debug (fun m -> m "Hop limit exceeded")
  | Ok { dst= Ipaddr.V4 dst; _ } when Ipaddr.V4.compare dst address = 0 -> ()
  | Ok hdr ->
    match route state hdr.Nat.dst with
    | None -> Logs.debug (fun m -> m "No peer for %a" Ipaddr.pp hdr.Nat.dst)
    | Some _ when hdr.Nat.len > state.cfg.mtu && hdr.Nat.df ->
      let mtu = state.cfg.mtu in
      begin match hdr.Nat.dst, state.inner.Inner.cidrv6 with
      | Ipaddr.V4 _, _ -> to_private state (too_big buf ~src:address ~mtu:state.cfg.mtu |> SBytes.make)
      | Ipaddr.V6 _, Some cidr ->
        let src = Ipaddr.V6.Prefix.address cidr in
        to_private state (too_big6 buf ~len:hdr.Nat.len ~src ~mtu |> SBytes.make)
      | Ipaddr.V6 _, None -> () end
    | Some peer -> to_peer state ~timestamp ~now peer slice

let _1ms = 1_000_000

let rec clock events bruit =
  let now = Mkernel.clock_monotonic () in
  let delay = match Bruit.deadline bruit with
    | Some at -> at - now
    | None -> 500 * _1ms in
  Mkernel.sleep (Int.max (10 * _1ms) (Int.min delay (500 * _1ms)));
  Events.push events `Tick;
  clock events bruit

let rec go state =
  let ev = Events.pop events in
  let timestamp = Mkernel.clock_wall () in
  let now = Mkernel.clock_monotonic () in
  begin match ev with
  | `Out (from, ds, pkt) ->
    let pending = Events.length events in
    begin match Bruit.packet_into state.bruit ~timestamp ~now ~pending ~ds ~from pkt state.rx with
    | Ok actions -> run state ~timestamp ~now actions
    | Error err ->
      Logs.debug (fun m -> m "Invalid WireGuard packet from: %a: %a"
        Ipaddr.pp from.Zostera.Addr.ipaddr Zostera.pp_error err) end
  | `In str -> forward state ~timestamp ~now str
  | `Tick -> run state ~timestamp ~now (Bruit.tick state.bruit ~timestamp ~now)
  end;
  go state

module RNG = Mirage_crypto_rng.Fortuna

let rng =
  let fn () = Mirage_crypto_rng_mkernel.initialize (module RNG) in
  let finally = Mirage_crypto_rng_mkernel.kill in
  Mkernel.map fn Mkernel.[] |> Mkernel.finally finally

let run _quiet cfg (cidr4, gateway4, ipv6, ipv6_gateway) (private_cidr, gateway, cidrv6, gateway6) _metrics =
  let on_udp from ds pkt = Events.push events (`Out (from, ds, pkt)) in
  let on_ipv4 pkt = Events.push events (`In pkt) in
  let outer = Outer.device ~name:"service" ?ipv6 ?ipv6_gateway ?gateway:gateway4 ~port:cfg.Wgd_cli.port
    ~handler:on_udp cidr4 in
  let inner = Inner.device ~name:"private" ~handler:on_ipv4 private_cidr ?cidrv6 in
  Mkernel.(run [ rng; outer; inner; _metrics ])
  @@ fun _rng outer inner _metrics () ->
  let bruit = Bruit.create cfg.identity in
  let peers = Hashtbl.create 0x10 in
  let rx = Bytes.create 0x10_000 in
  let state = { cfg; bruit; outer; inner; gateway; gateway6; peers; rx } in
  Logs.info (fun m -> m "Our public key: %s"
    (Base64.encode_string (Zostera.octets_of_public (Zostera.public cfg.identity))));
  let add peer =
    let now = Mkernel.clock_monotonic () in
    let timestamp = Mkernel.clock_wall () in
    match Bruit.add ?psk:peer.Wgd_cli.psk bruit ~timestamp ~now peer.public with
    | Ok actions ->
      Hashtbl.replace peers (key peer.public) peer;
      run state ~timestamp ~now actions
    | Error err -> Fmt.failwith "Impossible to add a peer: %a" Zostera.pp_error err in
  List.iter add cfg.peers;
  let clock = Miou.async @@ fun () -> clock events bruit in
  let finally () = Miou.cancel clock in
  Fun.protect ~finally @@ fun () ->
  go state

open Cmdliner

let docs_private = "PRIVATE NETWORK"

let private_ipv4 =
  let doc =
    "Our IPv4 address (with its prefix) on the private network. The host must \
     route the addresses of our peers through it."
  in
  let cidr4 = Arg.conv (Ipaddr.V4.Prefix.of_string, Ipaddr.V4.Prefix.pp) in
  let open Arg in
  required
  & opt (some cidr4) None
  & info [ "private-ipv4" ] ~doc ~docs:docs_private ~docv:"CIDRV4"

let private_ipv6 =
  let doc =
    "Our IPv6 address (with its prefix) on the private network. The host must \
     route the addresses of our peers through it."
  in
  let cidr6 = Arg.conv (Ipaddr.V6.Prefix.of_string, Ipaddr.V6.Prefix.pp) in
  let open Arg in
  value
  & opt (some cidr6) None
  & info [ "private-ipv6" ] ~doc ~docs:docs_private ~docv:"CIDRV6"

let private_ipv4_gateway =
  let doc =
    "The gateway on the private network to which we send packets from our \
     peers which are not on the private network (usually, the host)."
  in
  let ipv4 = Arg.conv (Ipaddr.V4.of_string, Ipaddr.V4.pp) in
  let open Arg in
  value
  & opt (some ipv4) None
  & info [ "private-ipv4-gateway" ] ~doc ~docs:docs_private ~docv:"IPV4"

let private_ipv6_gateway =
  let doc =
    "The gateway on the private network to which we send packets from our \
     peers which are not on the private network (usually, the host)."
  in
  let ipv6 = Arg.conv (Ipaddr.V6.of_string, Ipaddr.V6.pp) in
  let open Arg in
  value
  & opt (some ipv6) None
  & info [ "private-ipv6-gateway" ] ~doc ~docs:docs_private ~docv:"IPV6"

let ipv6 =
  let parser str = match String.lowercase_ascii str with
    | "eui64" -> Ok Mnet.IPv6.EUI64
    | "random" -> Ok Mnet.IPv6.Random
    | str ->
      let ( let* ) = Result.bind in
      let* ipv6 = Ipaddr.V6.Prefix.of_string str in
      Ok (Mnet.IPv6.Static ipv6) in
  let pp ppf = function
    | Mnet.IPv6.EUI64 -> Fmt.string ppf "eui64"
    | Mnet.IPv6.Random -> Fmt.string ppf "random"
    | Mnet.IPv6.Static ipv6 -> Ipaddr.V6.Prefix.pp ppf ipv6 in
  let ipv6 = Arg.conv (parser, pp) in
  let doc = "The IPv6 address of the unikernel" in
  let open Arg in
  value & opt (some ipv6) None & info [ "ipv6" ] ~doc ~docv:"IPv6"

let setup_service =
  let open Term in
  const (fun cidr4 gateway4 ipv6 ipv6_gateway -> (cidr4, gateway4, ipv6, ipv6_gateway))
  $ Mnet_cli.ipv4
  $ Mnet_cli.ipv4_gateway
  $ ipv6
  $ Mnet_cli.ipv6_gateway

let setup_private =
  let open Term in
  const (fun cidr4 gateway4 ipv6 ipv6_gateway -> (cidr4, gateway4, ipv6, ipv6_gateway))
  $ private_ipv4
  $ private_ipv4_gateway
  $ private_ipv6
  $ private_ipv6_gateway

let docs_metrics = "METRICS"

let metrics_ipv4 =
  let doc =
    "The IPv4 address (with its prefix) of the metrics interface. If it is not \
     specified (and a metrics destination is given), the metrics interface is \
     configured via a DHCP server."
  in
  let cidr4 = Arg.conv (Ipaddr.V4.Prefix.of_string, Ipaddr.V4.Prefix.pp) in
  let open Arg in
  value
  & opt (some cidr4) None
  & info [ "metrics-ipv4" ] ~doc ~docs:docs_metrics ~docv:"CIDRV4"

let metrics_ipv4_gateway =
  let doc = "The IPv4 gateway of the metrics interface." in
  let gateway4 = Arg.conv (Ipaddr.V4.of_string, Ipaddr.V4.pp) in
  let open Arg in
  value
  & opt (some gateway4) None
  & info [ "metrics-ipv4-gateway" ] ~doc ~docs:docs_metrics ~docv:"IPV4"

let metrics =
  let doc =
    "The address of the Telegraf server which collects metrics. If it is not \
     specified, metrics are not reported."
  in
  let pp ppf (ipaddr, port) = Fmt.pf ppf "%a:%d" Ipaddr.pp ipaddr port in
  let addr = Arg.conv (Ipaddr.with_port_of_string ~default:8094, pp) in
  let open Arg in
  value
  & opt (some addr) None
  & info [ "metrics" ] ~doc ~docs:docs_metrics ~docv:"IPADDR"

let name ~default =
  let doc = "The name of the unikernel." in
  let open Arg in
  value
  & opt string default
  & info [ "name" ] ~doc ~docs:docs_metrics ~docv:"NAME"

let setup_metrics ipv4 gateway dst name =
  let cfg = Option.map (fun ipv4 -> (ipv4, gateway)) ipv4 in
  let dst, port =
    match dst with
    | Some (dst, port) -> (Some dst, Some port)
    | None -> (None, None)
  in
  Tally_mnet.device ~device:"metrics" ~name cfg ?port dst

let setup_metrics ~default =
  let open Term in
  const setup_metrics $ metrics_ipv4 $ metrics_ipv4_gateway $ metrics
  $ name ~default

let term =
  let open Term in
  const run
  $ Mnet_cli.setup_logs
  $ Wgd_cli.setup
  $ setup_service
  $ setup_private
  $ setup_metrics ~default:"wgd"

let cmd =
  let doc = "A WireGuard server which routes its peers to a private network." in
  let info = Cmd.info "wgd" ~doc in
  Cmd.v info term

let () = Cmd.(exit @@ eval cmd)
