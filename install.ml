let install =
  {text|
bin: [
  "wgd.hvt"
  "wgd.hvt.debug" {"../wgd.hvt.debug"}
  "wg.hvt"
]
|text}

let () = match Sys.argv with
  | [| _; "wgd" |] -> print_string {text|bin: [
  "wgd.hvt"
  "wgd.hvt.debug" {"../wgd.hvt.debug"}
]|text}
  | _ -> print_string install
