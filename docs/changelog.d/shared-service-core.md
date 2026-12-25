- `segue-service`: `Service::start_product` lets a sibling product run the same
  protection core with its own data-plane core, bundle check and AI list.
  `Service::start` is Segue's and behaves as before.
- `segue-service`: a macOS machine (`mac`, `pf`) puts the same service core on
  a PF anchor and `/etc/resolver`. Segue's Mac helper is still the Swift one.
- `segue-app-core`: `Transport::Endpoints` reaches a service by another pipe
  name, or by a Unix socket off Windows.
- `segue-service`: `HttpControl` also reads a chunked reply, which Go cores send
  for anything over 2 KB.
