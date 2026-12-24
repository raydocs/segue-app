- `segue-client`: a `Core` trait separates "which data-plane core runs" from
  the connect flow. `SegueKernel` is the only core here and
  `Client::prepare` still uses it, with the same config bytes and digest.
  `Client::prepare_with` takes another core, so a sibling product can link
  the client with its own. A core's refusal is `PrepareError::Core(code)`.
