type error =
  [ `Invalid_IPv4_packet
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

val decode : ?off:int -> string -> (hdr, [> error ]) result
val inbound : t -> now:int -> ?hdr:hdr -> bytes Slice.t -> ((Ipaddr.V4.t * bytes Slice.t) list, [> error ]) result
val outbound : t -> now:int -> ?mss:int -> ?hdr:hdr -> bytes Slice.t -> (int, [> error ]) result
val fragment : bytes Slice.t -> mtu:int -> bytes Slice.t list
