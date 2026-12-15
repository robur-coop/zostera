let ( let* ) = Result.bind
let src = Logs.Src.create "zostera.inner"

module Log = (val Logs.src_log src : Logs.LOG)
module SBstr = Slice_bstr
module SBytes = Slice_bytes

type t =
  { ethd : Ethernet.daemon
  ; arpd : ARPv4.daemon
  ; eth : Ethernet.t
  ; arp : ARPv4.t
  ; ipv6 : (Mnet.IPv6.t * Mnet.IPv6.daemon) option
  ; cidrv6 : Ipaddr.V6.Prefix.t option
  ; cidr : Ipaddr.V4.Prefix.t
  ; orphans : unit Miou.orphans
  ; pending : (Ipaddr.V4.t, int) Hashtbl.t }

let device ~name ~handler:fn ?cidrv6 cidr =
  let fn net () =
    let mac = Macaddr.of_octets_exn (Mkernel.Net.mac net :> string) in
    let connect () =
      let* ethd, eth = Ethernet.create ~mtu:(Mkernel.Net.mtu net) mac net in
      let* arpd, arp = ARPv4.create ~ipaddr:(Ipaddr.V4.Prefix.address cidr) eth in
      let* ipv6 = match cidrv6 with
        | Some ipv6 ->
          let* ipv6, ipv6d = Mnet.IPv6.create eth (Mnet.IPv6.Static ipv6) in
          Ok (Some (ipv6, ipv6d))
        | None -> Ok None in
      let handler pkt = match pkt.Ethernet.protocol with
        | Ethernet.ARPv4 -> ARPv4.transfer arp pkt
        | Ethernet.IPv4 ->
          let payload = pkt.Ethernet.payload in
          let plen = SBstr.length payload in
          if plen >= 20 then
            let len = SBstr.get_uint16_be payload 2 in
            if len >= 20 && len <= plen then begin
              let buf = Bytes.make ((len + 15) land (lnot 15)) '\000' in
              SBstr.blit_to_bytes payload ~src_off:0 buf ~dst_off:0 ~len;
              fn (SBytes.make buf ~off:0 ~len)
            end
        | Ethernet.IPv6 when Option.is_some cidrv6 ->
          let cidrv6 = Option.get cidrv6 in
          let ipv6, _ = Option.get ipv6 in
          let payload = pkt.Ethernet.payload in
          let plen = SBstr.length payload in
          if plen >= 40 then
            let len = 40 + SBstr.get_uint16_be payload 4 in
            let dst = SBstr.sub_string payload ~off:24 ~len:16 in
            let dst = Ipaddr.V6.of_octets_exn dst in
            if len <= plen then
              if Ipaddr.V6.is_multicast dst
              || Ipaddr.V6.Prefix.(mem dst link)
              || Ipaddr.V6.compare dst (Ipaddr.V6.Prefix.address cidrv6) = 0
              then Mnet.IPv6.input ipv6 pkt
              else begin
                let buf = Bytes.make ((len + 15) land (lnot 15)) '\000' in
                SBstr.blit_to_bytes payload ~src_off:0 buf ~dst_off:0 ~len;
                fn (SBytes.make buf ~off:0 ~len)
              end
         | Ethernet.IPv6 -> () in
      Ethernet.set_handler eth handler;
      let orphans = Miou.orphans () and pending = Hashtbl.create 0x7ff in
      Ok { ethd; arpd; eth; arp; ipv6; cidr; cidrv6; orphans; pending } in
    match connect () with
    | Ok inner -> inner
    | Error `MTU_too_small -> Fmt.failwith "%s: MTU too small" name in
  let finally t =
    Option.iter (fun (_, daemon) -> Mnet.IPv6.kill daemon) t.ipv6;
    ARPv4.kill t.arpd;
    Ethernet.kill t.ethd in
  Mkernel.(map fn [ net name ]) |> Mkernel.finally finally

let rec clean_up orphans = match Miou.care orphans with
  | None | Some None -> ()
  | Some (Some prm) ->
    begin match Miou.await prm with
    | Ok () -> clean_up orphans
    | Error exn ->
      Log.warn (fun m -> m "Unexpected exception from ARPv4 resolution promise: %a" Fmt.exn exn);
      clean_up orphans end

let transmitv4 inner mac slice =
  let send { Slice.buf; off; len } =
    let fn bstr = Bstr.blit_from_bytes buf ~src_off:off bstr ~dst_off:0 ~len; len in
    Ethernet.write_directly_into inner.eth ~len ~dst:mac ~protocol:Ethernet.IPv4 fn in
  List.iter send (Nat.fragment slice ~mtu:(Ethernet.mtu inner.eth))

let _MAX_PENDING = 16

let resolve_and_transmit inner dst { Slice.buf; off; len } =
  let pending = Option.value ~default:0 (Hashtbl.find_opt inner.pending dst) in
  if pending >= _MAX_PENDING
  then Log.debug (fun m -> m "Too many packets are waiting for %a" Ipaddr.V4.pp dst)
  else begin
    let slice = SBytes.make (Bytes.sub buf off len) in (* NOTE(dinosaure): the copy is important here. *)
    Hashtbl.replace inner.pending dst (pending + 1);
    let finally () = match Hashtbl.find_opt inner.pending dst with
      | Some n when n > 1 -> Hashtbl.replace inner.pending dst (n - 1)
      | _ -> Hashtbl.remove inner.pending dst in
    ignore @@ Miou.async ~orphans:inner.orphans @@ fun () ->
    Fun.protect ~finally @@ fun () ->
    match ARPv4.query inner.arp dst with
    | Ok mac -> transmitv4 inner mac slice
    | Error err ->
      Log.debug (fun m -> m "Impossible to reach %a: %a" Ipaddr.V4.pp dst ARPv4.pp_error err)
  end

let sendv4 inner dst slice =
  clean_up inner.orphans;
  let mtu = Ethernet.mtu inner.eth in
  let df = SBytes.get_uint16_be slice 6 land 0x4000 <> 0 in
  if SBytes.length slice > mtu && df
  then Log.warn (fun m -> m "Packet too bug for %a (%d byte(s))" Ipaddr.V4.pp dst (SBytes.length slice))
  else match ARPv4.ask inner.arp dst with
    | Some mac -> transmitv4 inner mac slice
    | None -> resolve_and_transmit inner dst slice

let sendv6 inner dst { Slice.buf; off; len } =
  match inner.ipv6 with
  | None ->
    Log.debug (fun m -> m "IPv6 is disabled on the private network")
  | Some _ when len > Ethernet.mtu inner.eth ->
    Log.warn (fun m -> m "IPv6 packet too big for %a (%d byte(s))" Ipaddr.V6.pp dst len)
  | Some (ipv6, _) ->
    let pkt = Bytes.sub_string buf off len in
    let fn bstr = Bstr.blit_from_string pkt ~src_off:0 bstr ~dst_off:0 ~len in
    Mnet.IPv6.forward ipv6 ~next_hop:dst ~len fn

let deliver inner nat ~allowed ~now buf len =
  match Nat.decode4 (Bytes.unsafe_to_string buf) with
  | Error _ -> Log.debug (fun m -> m "Invalid packet from the tunnel")
  | Ok hdr when hdr.Nat.len > len -> Log.warn (fun m -> m "Dishonest packet size from the tunnel")
  | Ok hdr when not (allowed (Ipaddr.V4 hdr.Nat.src4)) ->
    Log.warn (fun m -> m "Packet from %a is not allowed by the peer" Ipaddr.V4.pp hdr.Nat.src4)
  | Ok hdr ->
    let send (dst, slice) =
      if Ipaddr.V4.Prefix.mem dst inner.cidr
      then sendv4 inner dst slice
      else Log.warn (fun m -> m "%a is not on the private network" Ipaddr.V4.pp dst) in
    let pkt = SBytes.make buf ~off:0 ~len:hdr.Nat.len in
    begin match Nat.inbound nat ~hdr ~now pkt with
    | Ok pkts -> List.iter send pkts
    | Error err ->
      Log.debug (fun m -> m "Drop a packet from %a: %a" Ipaddr.V4.pp hdr.Nat.src4 Nat.pp_error err) end
