# `abort` closes the connection without a response. Hurl can't expect that, so
# each config has a proxy in front of the site that aborts: the proxy answers
# with the error that it got from its upstream, which is EOF in this case.

# Configure Caddy with abort directive
POST http://localhost:2019/load
Content-Type: text/caddyfile
```
{
	skip_install_trust
	http_port     9080
	https_port    9443
	local_certs
}
localhost {
	reverse_proxy localhost:9081
	handle_errors {
		respond "{err.message}"
	}
}
http://localhost:9081 {
	abort
	respond "This should not be reached"
}
```
HTTP 200

# abort closes the connection before respond runs
GET https://localhost:9443
[Options]
insecure: true
HTTP 502
[Asserts]
body == "EOF"


# Configure Caddy with conditional abort
POST http://localhost:2019/load
Content-Type: text/caddyfile
```
{
	skip_install_trust
	http_port     9080
	https_port    9443
	local_certs
}
localhost {
	reverse_proxy localhost:9081
	handle_errors {
		respond "{err.message}"
	}
}
http://localhost:9081 {
	@blocked path /blocked*
	abort @blocked
	respond "OK"
}
```
HTTP 200

# abort affects matching paths
GET https://localhost:9443/blocked
[Options]
insecure: true
HTTP 502
[Asserts]
body == "EOF"

# abort doesn't affect other paths
GET https://localhost:9443/allowed
[Options]
insecure: true
HTTP 200
[Asserts]
body == "OK"


# Configure Caddy with abort in route
POST http://localhost:2019/load
Content-Type: text/caddyfile
```
{
	skip_install_trust
	http_port     9080
	https_port    9443
	local_certs
}
localhost {
	reverse_proxy localhost:9081
	handle_errors {
		respond "{err.message}"
	}
}
http://localhost:9081 {
	route /api/* {
		@invalid header !X-API-Key
		abort @invalid
		respond "API OK"
	}
	respond "Not API"
}
```
HTTP 200

# abort in route for matching condition
GET https://localhost:9443/api/users
[Options]
insecure: true
HTTP 502
[Asserts]
body == "EOF"

# the route continues if the condition doesn't match
GET https://localhost:9443/api/users
X-API-Key: secret
[Options]
insecure: true
HTTP 200
[Asserts]
body == "API OK"

# abort in route doesn't affect paths outside of the route
GET https://localhost:9443/other
[Options]
insecure: true
HTTP 200
[Asserts]
body == "Not API"
