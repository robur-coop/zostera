type error =
  [ `Invalid_IPv4_packet
  | `Invalid_IP_packet
  | `TTL_exceeded
  | `All_ports_used
  | `Msg of string ]

val pp_error : error Fmt.t

type t

val create : Ipaddr.V4.t -> t
val size : t -> int
val clean_up : t -> now:int -> unit

type hdr =
  { src : Ipaddr.t
  ; dst : Ipaddr.t
  ; len : int
  ; df : bool }

type ipv4_hdr =              
  { ihl : int                
  ; src4 : Ipaddr.V4.t
  ; dst4 : Ipaddr.V4.t
  ; len : int
  ; uid : int
  ; df : bool
  ; mf : bool
  ; foff : int (* in bytes *)
  ; proto : int }

val decode : ?off:int -> string -> (hdr, [> error ]) result
val decode4 : ?off:int -> string -> (ipv4_hdr, [> error ]) result
val inbound : t -> now:int -> ?hdr:ipv4_hdr -> bytes Slice.t -> ((Ipaddr.V4.t * bytes Slice.t) list, [> error ]) result
val outbound : t -> now:int -> ?mss:int -> ?hdr:ipv4_hdr -> bytes Slice.t -> (int, [> error ]) result
val fragment : bytes Slice.t -> mtu:int -> bytes Slice.t list
