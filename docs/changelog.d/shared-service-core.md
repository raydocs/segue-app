- `segue-service`: `Service::start_product` lets a sibling product run the same
  protection core with its own data-plane core, bundle check and AI list.
  `Service::start` is Segue's and behaves as before.
- `segue-service`: a macOS machine (`mac`, `pf`) puts the same service core on
  a PF anchor and `/etc/resolver`. Segue's Mac helper is still the Swift one.
- `segue-app-core`: `Transport::Endpoints` reaches a service by another pipe
  name, or by a Unix socket off Windows.
- `segue-service`: `HttpControl` also reads a chunked reply, which Go cores send
  for anything over 2 KB.
- `segue-service`: another product can run as its own Windows service
  (`run_product_service`, `supervise`), and its test installer can be built
  unsigned with the `unsigned-test-package` feature, which no Segue build uses.
- `segue-service`: the macOS machine gives its PF reference back even when a
  later process removes the lock.
- `segue-app-core`: the view says when the service has stopped the kernel for
  good (`kernel_stopped`), and another product can name its diagnostics zip.
- `segue-service`: another product's service can run its own signed installer
  through the same checks as `update_run` (`win::setup::serve_product`).
- `segue-app-core`: a diagnostics export can be given values to cut out.
