# Spec: fs directive — selects which named filesystem to use for file_server etc.
# Only the "default" (OS) filesystem is available without external plugins, so
# the conditional test selects a name that doesn't exist to see a difference.

# Configure Caddy with explicit default filesystem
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
	root * {{indexed_root}}
	fs default
	file_server
}
```
HTTP 200

# PROPERTY: `fs default` selects the OS-backed filesystem and serves files normally
GET https://localhost:9443/index.txt
[Options]
insecure: true
HTTP 200
[Asserts]
body == "index.txt"


# PROPERTY: default filesystem honors index files for directory requests
GET https://localhost:9443/
[Options]
insecure: true
HTTP 200
[Asserts]
header "Content-Type" contains "text/html"
body contains "Index.html"


# Configure Caddy with `fs` applied conditionally via named matcher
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
	root * {{indexed_root}}
	@missing query fs=missing
	fs @missing missing
	file_server
}
```
HTTP 200

# PROPERTY: matcher-scoped `fs` selects the filesystem for matching requests
GET https://localhost:9443/index.txt?fs=missing
[Options]
insecure: true
HTTP 404


# PROPERTY: matcher-scoped `fs` does not affect other requests
GET https://localhost:9443/index.txt
[Options]
insecure: true
HTTP 200
[Asserts]
body == "index.txt"


# Configure Caddy with fs and browse listing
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
	root * {{unindexed_root}}
	fs default
	file_server browse
}
```
HTTP 200

# PROPERTY: fs default works with file_server browse (directory listing fallback)
GET https://localhost:9443/
[Options]
insecure: true
HTTP 200
[Asserts]
header "Content-Type" contains "text/html"
body contains ".gitkeep"
