- `segue-client`: a `Core` trait separates "which data-plane core runs" from
  the connect flow. `SegueKernel` is the only core here and
  `Client::prepare` still uses it, with the same config bytes and digest.
  `Client::prepare_with` takes another core, so a sibling product can link
  the client with its own. A core's refusal is `PrepareError::Core(code)`.
- `segue-client`: an `Egress` endpoint now says TCP or UDP, and a plan names
  the endpoints it dials (`KernelPlan::with_egress`), which the arm request
  carries. On the wire `transport` is optional and absent means TCP, so
  existing arm requests keep their bytes. No protector here reads `egress`
  yet, and `SegueKernel` plans leave it empty as before.
