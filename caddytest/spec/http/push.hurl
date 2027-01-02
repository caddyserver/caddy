# libcurl doesn't support HTTP/2 server push, so these tests read Caddy's debug
# log to see what the handler tries to push. A site on :9081 serves that log.
# Each run has its own folder in /tmp/caddy-push-spec, so that it can't read the
# log of an earlier run.

# Configure Caddy with push targets, one of them gated by a matcher
POST http://localhost:2019/load
Content-Type: text/caddyfile
[Options]
variable: run={{newUuid}}
```
{
	debug
	log {
		output file /tmp/caddy-push-spec/{{run}}/targets.log {
			roll_disabled
		}
		format json
		include http.handlers.push
	}
	skip_install_trust
	http_port     9080
	https_port    9443
	local_certs
}
localhost {
	@html path *.html
	push * /style.css
	push @html /script.js
	respond "Main"
}
:9081 {
	root * /tmp/caddy-push-spec
	file_server
}
```
HTTP 200

# push does not change the response
GET https://localhost:9443/page.html
[Options]
insecure: true
HTTP 200
[Asserts]
body == "Main"

GET https://localhost:9443/page.txt
[Options]
insecure: true
HTTP 200
[Asserts]
body == "Main"

# /style.css is pushed for both pages, /script.js only for the matching one
GET http://localhost:9081/{{run}}/targets.log
HTTP 200
[Asserts]
body matches /"uri":"\/page\.html".*"push_target":"\/style\.css"/
body matches /"uri":"\/page\.html".*"push_target":"\/script\.js"/
body matches /"uri":"\/page\.txt".*"push_target":"\/style\.css"/
body not matches /"uri":"\/page\.txt".*"push_target":"\/script\.js"/


# Configure Caddy with push driven by the Link header of the response
POST http://localhost:2019/load
Content-Type: text/caddyfile
```
{
	debug
	log {
		output file /tmp/caddy-push-spec/{{run}}/link.log {
			roll_disabled
		}
		format json
		include http.handlers.push
	}
	skip_install_trust
	http_port     9080
	https_port    9443
	local_certs
}
localhost {
	push
	header Link "</preload.css>; rel=preload; as=style"
	respond "Linked"
}
:9081 {
	root * /tmp/caddy-push-spec
	file_server
}
```
HTTP 200

# the client still gets the Link header
GET https://localhost:9443
[Options]
insecure: true
HTTP 200
[Asserts]
header "Link" contains "</preload.css>"
body == "Linked"

# bare push takes the resources from the Link header
GET http://localhost:9081/{{run}}/link.log
HTTP 200
[Asserts]
body contains "pushing Link resources"
body contains "/preload.css"
