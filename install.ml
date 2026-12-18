let install =
  {text|
bin: [
  "wgd.hvt"
  "wg.hvt"
]
|text}

let () = match Sys.argv with
  | [| _; "wgd" |] -> print_string {text|bin: [
  "wgd.hvt"
]|text}
  | _ -> print_string install
