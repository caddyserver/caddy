# Run this file first. It makes Caddy issue the certificates that the specs
# need. Caddy does that in the background, so the first TLS handshakes after
# this load can fail. Later loads find the certificates in Caddy's storage
# and have them ready at once, so the specs don't need any retries.

POST http://localhost:2019/load
Content-Type: text/caddyfile
```
{
	skip_install_trust
	http_port     9080
	https_port    9443
	local_certs
}
localhost, *.localhost {
	respond "ready"
}
```
HTTP 200

GET https://localhost:9443
[Options]
insecure: true
retry: 100
retry-interval: 100ms
HTTP 200
[Asserts]
body == "ready"

GET https://any.localhost:9443
[Options]
insecure: true
retry: 100
retry-interval: 100ms
HTTP 200
[Asserts]
body == "ready"
