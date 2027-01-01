// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package httpcaddyfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddytls"
)

func (st ServerType) buildTLSApp(
	pairings []sbAddrAssociation,
	options map[string]any,
	warnings []caddyconfig.Warning,
) (*caddytls.TLS, []caddyconfig.Warning, error) {
	tlsApp := &caddytls.TLS{CertificatesRaw: make(caddy.ModuleMap)}
	var certLoaders []caddytls.CertificateLoader

	httpPort := strconv.Itoa(caddyhttp.DefaultHTTPPort)
	if hp, ok := options["http_port"].(int); ok {
		httpPort = strconv.Itoa(hp)
	}
	autoHTTPS := []string{}
	if ah, ok := options["auto_https"].([]string); ok {
		autoHTTPS = ah
	}

	// find all hosts that share a server block with a hostless
	// key, so that they don't get forgotten/omitted by auto-HTTPS
	// (since they won't appear in route matchers)
	httpsHostsSharedWithHostlessKey := make(map[string]struct{})
	if !slices.Contains(autoHTTPS, "off") {
		for _, pair := range pairings {
			for _, sb := range pair.serverBlocks {
				for _, addr := range sb.parsedKeys {
					if addr.Host != "" {
						continue
					}

					// this server block has a hostless key, now
					// go through and add all the hosts to the set
					for _, otherAddr := range sb.parsedKeys {
						if otherAddr.Original == addr.Original {
							continue
						}
						if otherAddr.Host != "" && otherAddr.Scheme != "http" && otherAddr.Port != httpPort {
							httpsHostsSharedWithHostlessKey[otherAddr.Host] = struct{}{}
						}
					}
					break
				}
			}
		}
	}

	// a catch-all automation policy is used as a "default" for all subjects that
	// don't have custom configuration explicitly associated with them; this
	// is only to add if the global settings or defaults are non-empty
	catchAllAP, err := newBaseAutomationPolicy(options, warnings, false)
	if err != nil {
		return nil, warnings, err
	}
	if catchAllAP != nil {
		if tlsApp.Automation == nil {
			tlsApp.Automation = new(caddytls.AutomationConfig)
		}
		tlsApp.Automation.Policies = append(tlsApp.Automation.Policies, catchAllAP)
	}

	forcedAutomatedNames := make(map[string]struct{}) // explicitly configured to be automated, even if covered by a wildcard
	globalECHConfigured := false
	var globalECHConfigs []string
	echOpts, _ := options["ech"].(*echOptions)
	if echOpts != nil && echOpts.Default != nil {
		tlsApp.EncryptedClientHello = cloneECH(echOpts.Default)
		globalECHConfigured = true
		globalECHConfigs = echPublicNames(echOpts.Default.Configs)
	}
	globalECHPublicationCount := 0
	globalECHDomains := make(map[string]struct{})
	siteECHConfigured := false
	echOffHosts := make(map[string]struct{})
	if globalECHConfigured {
		globalECHPublicationCount = len(tlsApp.EncryptedClientHello.Publication)
	}

	for _, p := range pairings {
		// avoid setting up TLS automation policies for a server that is HTTP-only
		var addresses []string
		for _, addressWithProtocols := range p.addressesWithProtocols {
			addresses = append(addresses, addressWithProtocols.address)
		}
		if !listenersUseAnyPortOtherThan(addresses, httpPort) {
			continue
		}

		for _, sblock := range p.serverBlocks {
			// check the scheme of all the site addresses,
			// skip building AP if they all had http://
			if sblock.isAllHTTP() {
				continue
			}

			// get values that populate an automation policy for this block
			ap, err := newBaseAutomationPolicy(options, warnings, true)
			if err != nil {
				return nil, warnings, err
			}

			sblockHosts := sblock.hostsFromKeys(false)
			if len(sblockHosts) == 0 && catchAllAP != nil {
				ap = catchAllAP
			}
			echNames := echInnerNames(sblockHosts)
			if globalECHConfigured {
				if _, ok := sblock.pile["tls.ech"]; !ok {
					for _, name := range echNames {
						globalECHDomains[name] = struct{}{}
					}
				}
			}

			if echVals, ok := sblock.pile["tls.ech"]; ok {
				siteECHConfigured = true
				for _, echVal := range echVals {
					profileName := echVal.Value.(string)
					if profileName == echOff {
						for _, name := range echNames {
							echOffHosts[name] = struct{}{}
						}
						continue
					}
					var siteECH *caddytls.ECH
					if echOpts != nil {
						siteECH = echOpts.Profiles[profileName]
					}
					if siteECH == nil {
						return nil, warnings, fmt.Errorf("ech: unknown profile '%s'; define it with profile in the global ech option", profileName)
					}
					// a site without hosts is a catch-all; one whose hosts are all
					// IP addresses or Tailscale names has nothing ECH can protect
					if len(sblockHosts) > 0 && len(echNames) == 0 {
						warnings = append(warnings, caddyconfig.Warning{
							Message: fmt.Sprintf("ech: profile '%s' is not applied to %v, which has no hostname ECH can protect", profileName, slices.Sorted(slices.Values(sblockHosts))),
						})
						continue
					}
					if tlsApp.EncryptedClientHello == nil {
						tlsApp.EncryptedClientHello = new(caddytls.ECH)
					}
					for _, config := range siteECH.Configs {
						if !slices.Contains(tlsApp.EncryptedClientHello.Configs, config) {
							tlsApp.EncryptedClientHello.Configs = append(tlsApp.EncryptedClientHello.Configs, config)
						}
					}
					if len(siteECH.Publication) == 0 {
						tlsApp.EncryptedClientHello.Publication = append(
							tlsApp.EncryptedClientHello.Publication,
							newECHPublication(
								echPublicNames(siteECH.Configs),
								slices.Clone(echNames),
								options["dns"],
								&warnings,
							),
						)
						continue
					}
					for _, publication := range siteECH.Publication {
						publicationCopy := *publication
						publicationCopy.Configs = slices.Clone(publication.Configs)
						publicationCopy.Domains = slices.Clone(echNames)
						tlsApp.EncryptedClientHello.Publication = append(
							tlsApp.EncryptedClientHello.Publication,
							&publicationCopy,
						)
					}
				}
			}

			// on-demand tls
			if _, ok := sblock.pile["tls.on_demand"]; ok {
				ap.OnDemand = true
			}

			// collect hosts that are forced to have certs automated for their specific name
			if _, ok := sblock.pile["tls.force_automate"]; ok {
				for _, host := range sblockHosts {
					forcedAutomatedNames[host] = struct{}{}
				}
			}

			// reuse private keys tls
			if _, ok := sblock.pile["tls.reuse_private_keys"]; ok {
				ap.ReusePrivateKeys = true
			}

			if keyTypeVals, ok := sblock.pile["tls.key_type"]; ok {
				ap.KeyType = keyTypeVals[0].Value.(string)
			}

			if renewalWindowRatioVals, ok := sblock.pile["tls.renewal_window_ratio"]; ok {
				ap.RenewalWindowRatio = renewalWindowRatioVals[0].Value.(float64)
			} else if globalRenewalWindowRatio, ok := options["renewal_window_ratio"]; ok {
				ap.RenewalWindowRatio = globalRenewalWindowRatio.(float64)
			}

			// certificate issuers
			if issuerVals, ok := sblock.pile["tls.cert_issuer"]; ok {
				var issuers []certmagic.Issuer
				for _, issuerVal := range issuerVals {
					issuers = append(issuers, issuerVal.Value.(certmagic.Issuer))
				}
				if ap == catchAllAP && !reflect.DeepEqual(ap.Issuers, issuers) {
					// this more correctly implements an error check that was removed
					// below; try it with this config:
					//
					// :443 {
					// 	bind 127.0.0.1
					// }
					//
					// :443 {
					// 	bind ::1
					// 	tls {
					// 		issuer acme
					// 	}
					// }
					return nil, warnings, fmt.Errorf("automation policy from site block is also default/catch-all policy because of key without hostname, and the two are in conflict: %#v != %#v", ap.Issuers, issuers)
				}
				ap.Issuers = issuers
			}

			// certificate managers
			if certManagerVals, ok := sblock.pile["tls.cert_manager"]; ok {
				for _, certManager := range certManagerVals {
					certGetterName := certManager.Value.(caddy.Module).CaddyModule().ID.Name()
					ap.ManagersRaw = append(ap.ManagersRaw, caddyconfig.JSONModuleObject(certManager.Value, "via", certGetterName, &warnings))
				}
			}
			// custom bind host
			for _, cfgVal := range sblock.pile["bind"] {
				for _, iss := range ap.Issuers {
					// if an issuer was already configured and it is NOT an ACME issuer,
					// skip, since we intend to adjust only ACME issuers; ensure we
					// include any issuer that embeds/wraps an underlying ACME issuer
					var acmeIssuer *caddytls.ACMEIssuer
					if acmeWrapper, ok := iss.(acmeCapable); ok {
						acmeIssuer = acmeWrapper.GetACMEIssuer()
					}
					if acmeIssuer == nil {
						continue
					}

					// proceed to configure the ACME issuer's bind host, without
					// overwriting any existing settings
					if acmeIssuer.Challenges == nil {
						acmeIssuer.Challenges = new(caddytls.ChallengesConfig)
					}
					if acmeIssuer.Challenges.BindHost == "" {
						// only binding to one host is supported
						var bindHost string
						if asserted, ok := cfgVal.Value.(addressesWithProtocols); ok && len(asserted.addresses) > 0 {
							bindHost = asserted.addresses[0]
						}
						acmeIssuer.Challenges.BindHost = bindHost
					}
				}
			}

			// we used to ensure this block is allowed to create an automation policy;
			// doing so was forbidden if it has a key with no host (i.e. ":443")
			// and if there is a different server block that also has a key with no
			// host -- since a key with no host matches any host, we need its
			// associated automation policy to have an empty Subjects list, i.e. no
			// host filter, which is indistinguishable between the two server blocks
			// because automation is not done in the context of a particular server...
			// this is an example of a poor mapping from Caddyfile to JSON but that's
			// the least-leaky abstraction I could figure out -- however, this check
			// was preventing certain listeners, like those provided by plugins, from
			// being used as desired (see the Tailscale listener plugin), so I removed
			// the check: and I think since I originally wrote the check I added a new
			// check above which *properly* detects this ambiguity without breaking the
			// listener plugin; see the check above with a commented example config
			if len(sblockHosts) == 0 && catchAllAP == nil {
				// this server block has a key with no hosts, but there is not yet
				// a catch-all automation policy (probably because no global options
				// were set), so this one becomes it
				catchAllAP = ap
			}

			hostsNotHTTP := sblock.hostsFromKeysNotHTTP(httpPort)
			sort.Strings(hostsNotHTTP) // solely for deterministic test results

			// associate our new automation policy with this server block's hosts
			ap.SubjectsRaw = hostsNotHTTP

			// if a combination of public and internal names were given
			// for this same server block and no issuer was specified, we
			// need to separate them out in the automation policies so
			// that the internal names can use the internal issuer and
			// the other names can use the default/public/ACME issuer
			var ap2 *caddytls.AutomationPolicy
			if len(ap.Issuers) == 0 {
				var internal, external []string
				for _, s := range ap.SubjectsRaw {
					// do not create Issuers for Tailscale domains; they will be given a Manager instead
					if isTailscaleDomain(s) {
						continue
					}
					if !certmagic.SubjectQualifiesForCert(s) {
						return nil, warnings, fmt.Errorf("subject does not qualify for certificate: '%s'", s)
					}
					// we don't use certmagic.SubjectQualifiesForPublicCert() because of one nuance:
					// names like *.*.tld that may not qualify for a public certificate are actually
					// fine when used with OnDemand, since OnDemand (currently) does not obtain
					// wildcards (if it ever does, there will be a separate config option to enable
					// it that we would need to check here) since the hostname is known at handshake;
					// and it is unexpected to switch to internal issuer when the user wants to get
					// regular certificates on-demand for a class of certs like *.*.tld.
					if subjectQualifiesForPublicCert(ap, s) {
						external = append(external, s)
					} else {
						internal = append(internal, s)
					}
				}
				if len(external) > 0 && len(internal) > 0 {
					ap.SubjectsRaw = external
					apCopy := *ap
					ap2 = &apCopy
					ap2.SubjectsRaw = internal
					ap2.IssuersRaw = []json.RawMessage{caddyconfig.JSONModuleObject(caddytls.InternalIssuer{}, "module", "internal", &warnings)}
				}
			}

			if tlsApp.Automation == nil {
				tlsApp.Automation = new(caddytls.AutomationConfig)
			}
			tlsApp.Automation.Policies = append(tlsApp.Automation.Policies, ap)
			if ap2 != nil {
				tlsApp.Automation.Policies = append(tlsApp.Automation.Policies, ap2)
			}

			// certificate loaders
			if clVals, ok := sblock.pile["tls.cert_loader"]; ok {
				for _, clVal := range clVals {
					certLoaders = append(certLoaders, clVal.Value.(caddytls.CertificateLoader))
				}
			}
		}
	}
	if globalECHConfigured && siteECHConfigured {
		domains := make([]string, 0, len(globalECHDomains))
		for domain := range globalECHDomains {
			domains = append(domains, domain)
		}
		if globalECHPublicationCount == 0 {
			if len(domains) > 0 {
				tlsApp.EncryptedClientHello.Publication = append(
					tlsApp.EncryptedClientHello.Publication,
					newECHPublication(
						globalECHConfigs,
						domains,
						options["dns"],
						&warnings,
					),
				)
			}
		} else {
			publications := make([]*caddytls.ECHPublication, 0, len(tlsApp.EncryptedClientHello.Publication))
			for _, publication := range tlsApp.EncryptedClientHello.Publication[:globalECHPublicationCount] {
				if publication.Domains == nil {
					if len(domains) == 0 {
						continue
					}
					publication.Domains = slices.Clone(domains)
				}
				publications = append(publications, publication)
			}
			publications = append(publications, tlsApp.EncryptedClientHello.Publication[globalECHPublicationCount:]...)
			tlsApp.EncryptedClientHello.Publication = publications
		}
	}
	if siteECHConfigured && tlsApp.EncryptedClientHello != nil {
		var err error
		tlsApp.EncryptedClientHello.Publication, err = consolidateECHPublications(
			tlsApp.EncryptedClientHello.Publication,
		)
		if err != nil {
			return nil, warnings, err
		}
		for _, host := range slices.Sorted(maps.Keys(echOffHosts)) {
			for _, publication := range tlsApp.EncryptedClientHello.Publication {
				if publication.Domains == nil {
					return nil, warnings, fmt.Errorf("ech: %s uses 'ech off', but a catch-all site publishes ECH configs for every hostname", host)
				}
				if slices.Contains(publication.Domains, host) {
					return nil, warnings, fmt.Errorf("ech: %s uses 'ech off' in one site block, but another site block publishes ECH configs for it", host)
				}
			}
		}
		// an empty list would publish every config for every hostname, so
		// keep a publication without publishers, which publishes nothing
		if len(tlsApp.EncryptedClientHello.Publication) == 0 {
			tlsApp.EncryptedClientHello.Publication = []*caddytls.ECHPublication{{}}
		}
	}

	// group certificate loaders by module name, then add to config
	if len(certLoaders) > 0 {
		loadersByName := make(map[string]caddytls.CertificateLoader)
		for _, cl := range certLoaders {
			name := caddy.GetModuleName(cl)
			// ugh... technically, we may have multiple FileLoader and FolderLoader
			// modules (because the tls directive returns one per occurrence), but
			// the config structure expects only one instance of each kind of loader
			// module, so we have to combine them... instead of enumerating each
			// possible cert loader module in a type switch, we can use reflection,
			// which works on any cert loaders that are slice types
			if reflect.TypeOf(cl).Kind() == reflect.Slice {
				combined := reflect.ValueOf(loadersByName[name])
				if !combined.IsValid() {
					combined = reflect.New(reflect.TypeOf(cl)).Elem()
				}
				clVal := reflect.ValueOf(cl)
				for i := range clVal.Len() {
					combined = reflect.Append(combined, clVal.Index(i))
				}
				loadersByName[name] = combined.Interface().(caddytls.CertificateLoader)
			}
		}
		for certLoaderName, loaders := range loadersByName {
			tlsApp.CertificatesRaw[certLoaderName] = caddyconfig.JSON(loaders, &warnings)
		}
	}

	// set any of the on-demand options, for if/when on-demand TLS is enabled
	if onDemand, ok := options["on_demand_tls"].(*caddytls.OnDemandConfig); ok {
		if tlsApp.Automation == nil {
			tlsApp.Automation = new(caddytls.AutomationConfig)
		}
		tlsApp.Automation.OnDemand = onDemand
	}

	// set up "global" (to the TLS app) DNS provider config
	if globalDNS, ok := options["dns"]; ok && globalDNS != nil {
		tlsApp.DNSRaw = caddyconfig.JSONModuleObject(globalDNS, "name", globalDNS.(caddy.Module).CaddyModule().ID.Name(), nil)
	}

	// set up "global" (to the TLS app) DNS resolvers config
	if globalResolvers, ok := options["tls_resolvers"]; ok && globalResolvers != nil {
		tlsApp.Resolvers = globalResolvers.([]string)
	}

	// ECH outer server names need certificates, so include them in an
	// automation policy that applies any global options.
	if ech := tlsApp.EncryptedClientHello; ech != nil {
		// site blocks add configs and publications in no particular order,
		// so sort them; the global configs keep the order they were declared
		if siteECHConfigured {
			slices.SortStableFunc(ech.Configs[len(globalECHConfigs):], func(a, b caddytls.ECHConfiguration) int {
				return strings.Compare(a.PublicName, b.PublicName)
			})
			for _, publication := range ech.Publication {
				slices.Sort(publication.Configs)
				slices.Sort(publication.Domains)
			}
			slices.SortStableFunc(ech.Publication, func(a, b *caddytls.ECHPublication) int {
				if c := slices.Compare(a.Configs, b.Configs); c != 0 {
					return c
				}
				return slices.Compare(a.Domains, b.Domains)
			})
		}

		// outer server names will need certificates, so make sure they're included
		// in an automation policy for them that applies any global options. A name
		// that a site block's policy already covers keeps that policy, because a
		// second policy for it would be rejected as ambiguous or picked ahead of
		// the site's.
		ap, err := newBaseAutomationPolicy(options, warnings, true)
		if err != nil {
			return nil, warnings, err
		}
		for _, cfg := range ech.Configs {
			if cfg.PublicName == "" || automationPolicyCoversName(tlsApp.Automation, cfg.PublicName) {
				continue
			}
			ap.SubjectsRaw = append(ap.SubjectsRaw, cfg.PublicName)
		}
		// without subjects, the policy would apply to every name as a catch-all
		if len(ap.SubjectsRaw) > 0 {
			if tlsApp.Automation == nil {
				tlsApp.Automation = new(caddytls.AutomationConfig)
			}
			tlsApp.Automation.Policies = append(tlsApp.Automation.Policies, ap)
		}
	}

	// if the storage clean interval is a boolean, then it's "off" to disable cleaning
	if sc, ok := options["storage_check"].(string); ok && sc == "off" {
		tlsApp.DisableStorageCheck = true
	}

	// if the storage clean interval is a boolean, then it's "off" to disable cleaning
	if sci, ok := options["storage_clean_interval"].(bool); ok && !sci {
		tlsApp.DisableStorageClean = true
	}

	// set the storage clean interval if configured
	if storageCleanInterval, ok := options["storage_clean_interval"].(caddy.Duration); ok {
		if tlsApp.Automation == nil {
			tlsApp.Automation = new(caddytls.AutomationConfig)
		}
		tlsApp.Automation.StorageCleanInterval = storageCleanInterval
	}

	// set the expired certificates renew interval if configured
	if renewCheckInterval, ok := options["renew_interval"].(caddy.Duration); ok {
		if tlsApp.Automation == nil {
			tlsApp.Automation = new(caddytls.AutomationConfig)
		}
		tlsApp.Automation.RenewCheckInterval = renewCheckInterval
	}

	// set the OCSP check interval if configured
	if ocspCheckInterval, ok := options["ocsp_interval"].(caddy.Duration); ok {
		if tlsApp.Automation == nil {
			tlsApp.Automation = new(caddytls.AutomationConfig)
		}
		tlsApp.Automation.OCSPCheckInterval = ocspCheckInterval
	}

	// set whether OCSP stapling should be disabled for manually-managed certificates
	if ocspConfig, ok := options["ocsp_stapling"].(certmagic.OCSPConfig); ok {
		tlsApp.DisableOCSPStapling = ocspConfig.DisableStapling
	}

	// if any hostnames appear on the same server block as a key with
	// no host, they will not be used with route matchers because the
	// hostless key matches all hosts, therefore, it wouldn't be
	// considered for auto-HTTPS, so we need to make sure those hosts
	// are manually considered for managed certificates; we also need
	// to make sure that any of these names which are internal-only
	// get internal certificates by default rather than ACME
	var al caddytls.AutomateLoader
	internalAP := &caddytls.AutomationPolicy{
		IssuersRaw: []json.RawMessage{json.RawMessage(`{"module":"internal"}`)},
	}
	if !slices.Contains(autoHTTPS, "off") && !slices.Contains(autoHTTPS, "disable_certs") {
		for h := range httpsHostsSharedWithHostlessKey {
			al = append(al, h)
			if !certmagic.SubjectQualifiesForPublicCert(h) {
				internalAP.SubjectsRaw = append(internalAP.SubjectsRaw, h)
			}
		}
	}
	for name := range forcedAutomatedNames {
		if slices.Contains(al, name) {
			continue
		}
		al = append(al, name)
	}
	// names from the tls_automate_names global option are managed without a
	// site block of their own, so that asking for a certificate does not also
	// mean serving the name; like force_automate, an explicitly listed name is
	// managed even where auto-HTTPS would not have chosen it. Names that cannot
	// get a public certificate are given the internal issuer, the same
	// treatment they would get from a site block.
	if automateNames, ok := options["tls_automate_names"].([]string); ok {
		var publicNames []string
		for _, name := range automateNames {
			if slices.Contains(al, name) {
				continue
			}
			al = append(al, name)
			// a name that a site block already wrote a policy for keeps that
			// policy: it is more specific than anything the global options can
			// say, and a second policy naming the same subject is ambiguous --
			// adapting would fail outright. The name still belongs in the
			// automate loader, since a site block served only over HTTP does
			// not get its certificate managed by auto-HTTPS.
			if automationPolicyExistsForSubject(tlsApp.Automation, name) {
				continue
			}
			if certmagic.SubjectQualifiesForPublicCert(name) {
				publicNames = append(publicNames, name)
			} else {
				internalAP.SubjectsRaw = append(internalAP.SubjectsRaw, name)
			}
		}
		// the names still need an automation policy of their own, or they would
		// miss the issuer configured by global options -- the catch-all policy
		// that would otherwise carry it is dropped once every other policy
		// names its subjects. Consolidation folds this back into an identical
		// policy, so a name listed here ends up in the same place it would have
		// had it been given a site block.
		if len(publicNames) > 0 {
			// only worth a policy if it would carry something: either global
			// automation options, or ACME defaults filled in further below.
			// Without either, the names are managed with the defaults anyway,
			// and an empty policy would just be noise in the output.
			ap, err := newBaseAutomationPolicy(options, warnings, hasGlobalACMEDefaults(options))
			if err != nil {
				return nil, warnings, err
			}
			if ap != nil {
				ap.SubjectsRaw = publicNames
				if tlsApp.Automation == nil {
					tlsApp.Automation = new(caddytls.AutomationConfig)
				}
				tlsApp.Automation.Policies = append(tlsApp.Automation.Policies, ap)
			}
		}
	}
	slices.Sort(al) // to stabilize the adapt output
	if len(al) > 0 {
		tlsApp.CertificatesRaw["automate"] = caddyconfig.JSON(al, &warnings)
	}
	if len(internalAP.SubjectsRaw) > 0 {
		if tlsApp.Automation == nil {
			tlsApp.Automation = new(caddytls.AutomationConfig)
		}
		tlsApp.Automation.Policies = append(tlsApp.Automation.Policies, internalAP)
	}

	// if there are any global options set for issuers (ACME ones in particular), make sure they
	// take effect in every automation policy that does not have any issuers
	if tlsApp.Automation != nil {
		globalEmail := options["email"]
		globalACMECA := options["acme_ca"]
		if hasGlobalACMEDefaults(options) {
			for i := range tlsApp.Automation.Policies {
				ap := tlsApp.Automation.Policies[i]
				if len(ap.Issuers) == 0 && automationPolicyHasAllPublicNames(ap) {
					// for public names, create default issuers which will later be filled in with configured global defaults
					// (internal names will implicitly use the internal issuer at auto-https time)
					emailStr, _ := globalEmail.(string)
					ap.Issuers = caddytls.DefaultIssuers(emailStr)

					// if a specific endpoint is configured, can't use multiple default issuers
					if globalACMECA != nil {
						ap.Issuers = []certmagic.Issuer{new(caddytls.ACMEIssuer)}
					}
				}
			}
		}
	}

	// finalize and verify policies; do cleanup
	if tlsApp.Automation != nil {
		for i, ap := range tlsApp.Automation.Policies {
			// ensure all issuers have global defaults filled in
			for j, issuer := range ap.Issuers {
				err := fillInGlobalACMEDefaults(issuer, options)
				if err != nil {
					return nil, warnings, fmt.Errorf("filling in global issuer defaults for AP %d, issuer %d: %v", i, j, err)
				}
			}

			// encode all issuer values we created, so they will be rendered in the output
			if len(ap.Issuers) > 0 && ap.IssuersRaw == nil {
				for _, iss := range ap.Issuers {
					issuerName := iss.(caddy.Module).CaddyModule().ID.Name()
					ap.IssuersRaw = append(ap.IssuersRaw, caddyconfig.JSONModuleObject(iss, "module", issuerName, &warnings))
				}
			}
		}

		// consolidate automation policies that are the exact same
		tlsApp.Automation.Policies = consolidateAutomationPolicies(tlsApp.Automation.Policies)

		// ensure automation policies don't overlap subjects (this should be
		// an error at provision-time as well, but catch it in the adapt phase
		// for convenience)
		automationHostSet := make(map[string]struct{})
		for _, ap := range tlsApp.Automation.Policies {
			for _, s := range ap.SubjectsRaw {
				if _, ok := automationHostSet[s]; ok {
					return nil, warnings, fmt.Errorf("hostname appears in more than one automation policy, making certificate management ambiguous: %s", s)
				}
				automationHostSet[s] = struct{}{}
			}
		}

		// if nothing remains, remove any excess values to clean up the resulting config
		if len(tlsApp.Automation.Policies) == 0 {
			tlsApp.Automation.Policies = nil
		}
		if reflect.DeepEqual(tlsApp.Automation, new(caddytls.AutomationConfig)) {
			tlsApp.Automation = nil
		}
	}

	return tlsApp, warnings, nil
}

// echPublicNames returns the public names of configs.
func echPublicNames(configs []caddytls.ECHConfiguration) []string {
	publicNames := make([]string, 0, len(configs))
	for _, config := range configs {
		publicNames = append(publicNames, config.PublicName)
	}
	return publicNames
}

// echInnerNames returns the hosts that ECH can protect. Like the names the
// TLS app publishes by default, it leaves out IP addresses, which cannot
// be used with ECH, and Tailscale names. It also leaves out hosts with a
// placeholder, because publication domains are not expanded at runtime.
func echInnerNames(hosts []string) []string {
	names := make([]string, 0, len(hosts))
	for _, host := range hosts {
		if host == "" || certmagic.SubjectIsIP(host) ||
			strings.HasSuffix(host, ".ts.net") || strings.Contains(host, "{") {
			continue
		}
		names = append(names, host)
	}
	return names
}

// cloneECH copies ech, so that adapting the site blocks does not modify
// the parsed global options.
func cloneECH(ech *caddytls.ECH) *caddytls.ECH {
	clone := *ech
	clone.Configs = slices.Clone(ech.Configs)
	clone.Publication = nil
	for _, publication := range ech.Publication {
		publicationCopy := *publication
		publicationCopy.Configs = slices.Clone(publication.Configs)
		publicationCopy.Domains = slices.Clone(publication.Domains)
		clone.Publication = append(clone.Publication, &publicationCopy)
	}
	return &clone
}

// consolidateECHPublications merges the publications that have the same
// configs and publishers. It fails when a hostname, or the catch-all,
// would be protected by different configs. The same configs may still be
// published to a hostname by several publishers.
func consolidateECHPublications(
	publications []*caddytls.ECHPublication,
) ([]*caddytls.ECHPublication, error) {
	var consolidated []*caddytls.ECHPublication
	isCatchAll := make(map[int]bool)
	domainConfigs := make(map[string][]string)
	var catchAllConfigs []string
	hasCatchAll := false
	for _, publication := range publications {
		configs := slices.Sorted(slices.Values(publication.Configs))
		i := slices.IndexFunc(consolidated, func(existing *caddytls.ECHPublication) bool {
			return slices.Equal(existing.Configs, configs) &&
				reflect.DeepEqual(existing.PublishersRaw, publication.PublishersRaw)
		})
		if i < 0 {
			consolidated = append(consolidated, &caddytls.ECHPublication{
				Configs:       configs,
				PublishersRaw: publication.PublishersRaw,
			})
			i = len(consolidated) - 1
		}
		if len(publication.Domains) == 0 {
			if hasCatchAll && !slices.Equal(catchAllConfigs, configs) {
				return nil, errors.New("ech: catch-all sites select different ECH configs")
			}
			for _, domain := range slices.Sorted(maps.Keys(domainConfigs)) {
				if !slices.Equal(domainConfigs[domain], configs) {
					return nil, fmt.Errorf("ech: hostname %s has conflicting ECH assignments", domain)
				}
			}
			hasCatchAll = true
			catchAllConfigs = configs
			isCatchAll[i] = true
			consolidated[i].Domains = nil
			continue
		}
		for _, domain := range publication.Domains {
			if hasCatchAll && !slices.Equal(catchAllConfigs, configs) {
				return nil, fmt.Errorf("ech: hostname %s has conflicting ECH assignments", domain)
			}
			if assigned, ok := domainConfigs[domain]; ok && !slices.Equal(assigned, configs) {
				return nil, fmt.Errorf("ech: hostname %s has conflicting ECH assignments", domain)
			}
			domainConfigs[domain] = configs
			if !isCatchAll[i] && !slices.Contains(consolidated[i].Domains, domain) {
				consolidated[i].Domains = append(consolidated[i].Domains, domain)
			}
		}
	}
	return consolidated, nil
}

// newECHPublication publishes configs for domains with the global DNS
// provider, if there is one.
func newECHPublication(
	configs, domains []string,
	globalDNS any,
	warnings *[]caddyconfig.Warning,
) *caddytls.ECHPublication {
	publication := &caddytls.ECHPublication{
		Configs: configs,
		Domains: domains,
	}
	if globalDNS == nil {
		message := fmt.Sprintf("ech: no DNS provider is configured for %v, so these ECH configs will not be published", configs)
		if !slices.ContainsFunc(*warnings, func(warning caddyconfig.Warning) bool { return warning.Message == message }) {
			*warnings = append(*warnings, caddyconfig.Warning{Message: message})
		}
		return publication
	}
	publication.PublishersRaw = echDNSPublisher(globalDNS, warnings)
	return publication
}

// echDNSPublisher returns a DNS publisher that uses the global DNS provider.
func echDNSPublisher(globalDNS any, warnings *[]caddyconfig.Warning) caddy.ModuleMap {
	dnsModule := globalDNS.(caddy.Module)
	providerName := dnsModule.CaddyModule().ID.Name()
	return caddy.ModuleMap{
		"dns": caddyconfig.JSON(caddytls.ECHDNSPublisher{
			ProviderRaw: caddyconfig.JSONModuleObject(dnsModule, "name", providerName, warnings),
		}, warnings),
	}
}

type acmeCapable interface{ GetACMEIssuer() *caddytls.ACMEIssuer }

func fillInGlobalACMEDefaults(issuer certmagic.Issuer, options map[string]any) error {
	acmeWrapper, ok := issuer.(acmeCapable)
	if !ok {
		return nil
	}
	acmeIssuer := acmeWrapper.GetACMEIssuer()
	if acmeIssuer == nil {
		return nil
	}

	globalEmail := options["email"]
	globalACMECA := options["acme_ca"]
	globalACMECARoot := options["acme_ca_root"]
	globalACMEDNS, globalACMEDNSok := options["acme_dns"] // can be set to nil (to use globally-defined "dns" value instead), but it is still set
	globalACMEEAB := options["acme_eab"]
	globalPreferredChains := options["preferred_chains"]
	globalCertLifetime := options["cert_lifetime"]
	globalHTTPPort, globalHTTPSPort := options["http_port"], options["https_port"]
	globalDefaultBind := options["default_bind"]

	if globalEmail != nil && acmeIssuer.Email == "" {
		acmeIssuer.Email = globalEmail.(string)
	}
	if globalACMECA != nil && acmeIssuer.CA == "" {
		acmeIssuer.CA = globalACMECA.(string)
	}
	if globalACMECARoot != nil && !slices.Contains(acmeIssuer.TrustedRootsPEMFiles, globalACMECARoot.(string)) {
		acmeIssuer.TrustedRootsPEMFiles = append(acmeIssuer.TrustedRootsPEMFiles, globalACMECARoot.(string))
	}
	if globalACMEDNSok && (acmeIssuer.Challenges == nil || acmeIssuer.Challenges.DNS == nil || acmeIssuer.Challenges.DNS.ProviderRaw == nil) {
		globalDNS := options["dns"]
		if globalDNS == nil && globalACMEDNS == nil {
			return fmt.Errorf("acme_dns specified without DNS provider config, but no provider specified with 'dns' global option")
		}
		if acmeIssuer.Challenges == nil {
			acmeIssuer.Challenges = new(caddytls.ChallengesConfig)
		}
		if acmeIssuer.Challenges.DNS == nil {
			acmeIssuer.Challenges.DNS = new(caddytls.DNSChallengeConfig)
		}
		if globalACMEDNS != nil && acmeIssuer.Challenges.DNS.ProviderRaw == nil {
			// Set a global DNS provider if `acme_dns` is set
			acmeIssuer.Challenges.DNS.ProviderRaw = caddyconfig.JSONModuleObject(globalACMEDNS, "name", globalACMEDNS.(caddy.Module).CaddyModule().ID.Name(), nil)
		}
	}
	if globalACMEEAB != nil && acmeIssuer.ExternalAccount == nil {
		acmeIssuer.ExternalAccount = globalACMEEAB.(*acme.EAB)
	}
	if globalPreferredChains != nil && acmeIssuer.PreferredChains == nil {
		acmeIssuer.PreferredChains = globalPreferredChains.(*caddytls.ChainPreference)
	}
	// only configure alt HTTP and TLS-ALPN ports if the DNS challenge is not enabled (wouldn't hurt, but isn't necessary since the DNS challenge is exclusive of others)
	if globalHTTPPort != nil && (acmeIssuer.Challenges == nil || acmeIssuer.Challenges.DNS == nil) && (acmeIssuer.Challenges == nil || acmeIssuer.Challenges.HTTP == nil || acmeIssuer.Challenges.HTTP.AlternatePort == 0) {
		if acmeIssuer.Challenges == nil {
			acmeIssuer.Challenges = new(caddytls.ChallengesConfig)
		}
		if acmeIssuer.Challenges.HTTP == nil {
			acmeIssuer.Challenges.HTTP = new(caddytls.HTTPChallengeConfig)
		}
		acmeIssuer.Challenges.HTTP.AlternatePort = globalHTTPPort.(int)
	}
	if globalHTTPSPort != nil && (acmeIssuer.Challenges == nil || acmeIssuer.Challenges.DNS == nil) && (acmeIssuer.Challenges == nil || acmeIssuer.Challenges.TLSALPN == nil || acmeIssuer.Challenges.TLSALPN.AlternatePort == 0) {
		if acmeIssuer.Challenges == nil {
			acmeIssuer.Challenges = new(caddytls.ChallengesConfig)
		}
		if acmeIssuer.Challenges.TLSALPN == nil {
			acmeIssuer.Challenges.TLSALPN = new(caddytls.TLSALPNChallengeConfig)
		}
		acmeIssuer.Challenges.TLSALPN.AlternatePort = globalHTTPSPort.(int)
	}
	// If BindHost is still unset, fall back to the first default_bind address if set
	// This avoids binding the automation policy to the wildcard socket, which is unexpected behavior when a more selective socket is specified via default_bind
	// In BSD it is valid to bind to the wildcard socket even though a more selective socket is already open (still unexpected behavior by the caller though)
	// In Linux the same call will error with EADDRINUSE whenever the listener for the automation policy is opened
	if acmeIssuer.Challenges == nil || (acmeIssuer.Challenges.DNS == nil && acmeIssuer.Challenges.BindHost == "") {
		if defBinds, ok := globalDefaultBind.([]ConfigValue); ok && len(defBinds) > 0 {
			if abp, ok := defBinds[0].Value.(addressesWithProtocols); ok && len(abp.addresses) > 0 {
				if acmeIssuer.Challenges == nil {
					acmeIssuer.Challenges = new(caddytls.ChallengesConfig)
				}
				acmeIssuer.Challenges.BindHost = abp.addresses[0]
			}
		}
	}
	if globalCertLifetime != nil && acmeIssuer.CertificateLifetime == 0 {
		acmeIssuer.CertificateLifetime = globalCertLifetime.(caddy.Duration)
	}
	// apply global resolvers if DNS challenge is configured and resolvers are not already set
	globalResolvers := options["tls_resolvers"]
	if globalResolvers != nil && acmeIssuer.Challenges != nil && acmeIssuer.Challenges.DNS != nil {
		// Check if DNS challenge is actually configured
		hasDNSChallenge := globalACMEDNSok || acmeIssuer.Challenges.DNS.ProviderRaw != nil
		if hasDNSChallenge && len(acmeIssuer.Challenges.DNS.Resolvers) == 0 {
			acmeIssuer.Challenges.DNS.Resolvers = globalResolvers.([]string)
		}
	}
	return nil
}

// implicitACMEIssuers returns the issuers to use for ACME-related tls
// shortcuts such as ca, ca_root, and dns. If any global cert_issuer options
// configure ACME issuers, those become the templates for the local shortcut
// configuration; otherwise, default ACME issuers are used.
func implicitACMEIssuers(h Helper, acmeIssuer *caddytls.ACMEIssuer) []certmagic.Issuer {
	globalIssuers, _ := h.Option("cert_issuer").([]certmagic.Issuer)

	var implicitIssuers []certmagic.Issuer
	for _, issuer := range globalIssuers {
		acmeWrapper, ok := issuer.(acmeCapable)
		if !ok {
			continue
		}
		baseIssuer := acmeWrapper.GetACMEIssuer()
		if baseIssuer == nil {
			continue
		}
		implicitIssuers = append(implicitIssuers, mergeACMEIssuers(baseIssuer, acmeIssuer))
	}
	if len(implicitIssuers) > 0 {
		return implicitIssuers
	}

	// If an ACME CA endpoint was set locally, the user expects to use only that
	// CA rather than the usual default fallback issuers.
	defaultIssuers := caddytls.DefaultIssuers(acmeIssuer.Email)
	if acmeIssuer.CA != "" {
		defaultIssuers = []certmagic.Issuer{new(caddytls.ACMEIssuer)}
	}

	implicitIssuers = make([]certmagic.Issuer, 0, len(defaultIssuers))
	for _, issuer := range defaultIssuers {
		acmeWrapper, ok := issuer.(acmeCapable)
		if !ok {
			implicitIssuers = append(implicitIssuers, issuer)
			continue
		}
		baseIssuer := acmeWrapper.GetACMEIssuer()
		if baseIssuer == nil {
			implicitIssuers = append(implicitIssuers, issuer)
			continue
		}
		implicitIssuers = append(implicitIssuers, mergeACMEIssuers(baseIssuer, acmeIssuer))
	}
	return implicitIssuers
}

func mergeACMEIssuers(base, overrides *caddytls.ACMEIssuer) *caddytls.ACMEIssuer {
	if base == nil {
		return cloneACMEIssuer(overrides)
	}

	merged := cloneACMEIssuer(base)
	if overrides == nil {
		return merged
	}

	if overrides.CA != "" {
		merged.CA = overrides.CA
	}
	if overrides.TestCA != "" {
		merged.TestCA = overrides.TestCA
	}
	if overrides.Email != "" {
		merged.Email = overrides.Email
	}
	if overrides.Profile != "" {
		merged.Profile = overrides.Profile
	}
	if overrides.AccountKey != "" {
		merged.AccountKey = overrides.AccountKey
	}
	if overrides.ExternalAccount != nil {
		merged.ExternalAccount = cloneACMEEAB(overrides.ExternalAccount)
	}
	if overrides.ACMETimeout != 0 {
		merged.ACMETimeout = overrides.ACMETimeout
	}
	if len(overrides.TrustedRootsPEMFiles) > 0 {
		merged.TrustedRootsPEMFiles = appendUniqueStrings(merged.TrustedRootsPEMFiles, overrides.TrustedRootsPEMFiles...)
	}
	if overrides.PreferredChains != nil {
		merged.PreferredChains = cloneChainPreference(overrides.PreferredChains)
	}
	if overrides.CertificateLifetime != 0 {
		merged.CertificateLifetime = overrides.CertificateLifetime
	}
	if len(overrides.NetworkProxyRaw) > 0 {
		merged.NetworkProxyRaw = slices.Clone(overrides.NetworkProxyRaw)
	}
	merged.Challenges = mergeChallengesConfig(merged.Challenges, overrides.Challenges)

	return merged
}

func mergeChallengesConfig(base, overrides *caddytls.ChallengesConfig) *caddytls.ChallengesConfig {
	if base == nil {
		return cloneChallengesConfig(overrides)
	}
	merged := cloneChallengesConfig(base)
	if overrides == nil {
		return merged
	}

	merged.HTTP = mergeHTTPChallengeConfig(merged.HTTP, overrides.HTTP)
	merged.TLSALPN = mergeTLSALPNChallengeConfig(merged.TLSALPN, overrides.TLSALPN)
	merged.DNS = mergeDNSChallengeConfig(merged.DNS, overrides.DNS)
	if overrides.BindHost != "" {
		merged.BindHost = overrides.BindHost
	}
	if overrides.Distributed != nil {
		value := *overrides.Distributed
		merged.Distributed = &value
	}

	return merged
}

func mergeHTTPChallengeConfig(base, overrides *caddytls.HTTPChallengeConfig) *caddytls.HTTPChallengeConfig {
	if base == nil {
		return cloneHTTPChallengeConfig(overrides)
	}
	merged := cloneHTTPChallengeConfig(base)
	if overrides == nil {
		return merged
	}

	if overrides.Disabled {
		merged.Disabled = true
	}
	if overrides.AlternatePort != 0 {
		merged.AlternatePort = overrides.AlternatePort
	}

	return merged
}

func mergeTLSALPNChallengeConfig(base, overrides *caddytls.TLSALPNChallengeConfig) *caddytls.TLSALPNChallengeConfig {
	if base == nil {
		return cloneTLSALPNChallengeConfig(overrides)
	}
	merged := cloneTLSALPNChallengeConfig(base)
	if overrides == nil {
		return merged
	}

	if overrides.Disabled {
		merged.Disabled = true
	}
	if overrides.AlternatePort != 0 {
		merged.AlternatePort = overrides.AlternatePort
	}

	return merged
}

func mergeDNSChallengeConfig(base, overrides *caddytls.DNSChallengeConfig) *caddytls.DNSChallengeConfig {
	if base == nil {
		return cloneDNSChallengeConfig(overrides)
	}
	merged := cloneDNSChallengeConfig(base)
	if overrides == nil {
		return merged
	}

	if len(overrides.ProviderRaw) > 0 {
		merged.ProviderRaw = slices.Clone(overrides.ProviderRaw)
	}
	if overrides.PropagationDelay != 0 {
		merged.PropagationDelay = overrides.PropagationDelay
	}
	if overrides.PropagationTimeout != 0 {
		merged.PropagationTimeout = overrides.PropagationTimeout
	}
	if overrides.Resolvers != nil {
		merged.Resolvers = slices.Clone(overrides.Resolvers)
	}
	if overrides.OverrideDomain != "" {
		merged.OverrideDomain = overrides.OverrideDomain
	}
	if overrides.TTL != 0 {
		merged.TTL = overrides.TTL
	}

	return merged
}

func cloneACMEIssuer(iss *caddytls.ACMEIssuer) *caddytls.ACMEIssuer {
	if iss == nil {
		return nil
	}

	cloned := *iss
	cloned.Challenges = cloneChallengesConfig(iss.Challenges)
	cloned.ExternalAccount = cloneACMEEAB(iss.ExternalAccount)
	cloned.TrustedRootsPEMFiles = slices.Clone(iss.TrustedRootsPEMFiles)
	cloned.PreferredChains = cloneChainPreference(iss.PreferredChains)
	cloned.NetworkProxyRaw = slices.Clone(iss.NetworkProxyRaw)

	return &cloned
}

func cloneChallengesConfig(cfg *caddytls.ChallengesConfig) *caddytls.ChallengesConfig {
	if cfg == nil {
		return nil
	}

	cloned := *cfg
	cloned.HTTP = cloneHTTPChallengeConfig(cfg.HTTP)
	cloned.TLSALPN = cloneTLSALPNChallengeConfig(cfg.TLSALPN)
	cloned.DNS = cloneDNSChallengeConfig(cfg.DNS)
	if cfg.Distributed != nil {
		value := *cfg.Distributed
		cloned.Distributed = &value
	}

	return &cloned
}

func cloneHTTPChallengeConfig(cfg *caddytls.HTTPChallengeConfig) *caddytls.HTTPChallengeConfig {
	if cfg == nil {
		return nil
	}

	cloned := *cfg
	return &cloned
}

func cloneTLSALPNChallengeConfig(cfg *caddytls.TLSALPNChallengeConfig) *caddytls.TLSALPNChallengeConfig {
	if cfg == nil {
		return nil
	}

	cloned := *cfg
	return &cloned
}

func cloneDNSChallengeConfig(cfg *caddytls.DNSChallengeConfig) *caddytls.DNSChallengeConfig {
	if cfg == nil {
		return nil
	}

	cloned := *cfg
	cloned.ProviderRaw = slices.Clone(cfg.ProviderRaw)
	cloned.Resolvers = slices.Clone(cfg.Resolvers)

	return &cloned
}

func cloneACMEEAB(eab *acme.EAB) *acme.EAB {
	if eab == nil {
		return nil
	}

	cloned := *eab
	return &cloned
}

func cloneChainPreference(pref *caddytls.ChainPreference) *caddytls.ChainPreference {
	if pref == nil {
		return nil
	}

	cloned := *pref
	cloned.RootCommonName = slices.Clone(pref.RootCommonName)
	cloned.AnyCommonName = slices.Clone(pref.AnyCommonName)
	if pref.Smallest != nil {
		value := *pref.Smallest
		cloned.Smallest = &value
	}

	return &cloned
}

func appendUniqueStrings(existing []string, additions ...string) []string {
	for _, value := range additions {
		if !slices.Contains(existing, value) {
			existing = append(existing, value)
		}
	}
	return existing
}

// automationPolicyExistsForSubject reports whether some automation policy
// already names subject. Subjects are compared exactly, which is the same
// comparison the adapter uses to reject overlapping policies; a catch-all
// policy names no subjects and so never matches.
func automationPolicyExistsForSubject(automation *caddytls.AutomationConfig, subject string) bool {
	if automation == nil {
		return false
	}
	return slices.ContainsFunc(automation.Policies, func(ap *caddytls.AutomationPolicy) bool {
		return slices.Contains(ap.SubjectsRaw, subject)
	})
}

// automationPolicyCoversName reports whether some automation policy with
// subjects would be selected for the ECH public name at runtime. The TLS app
// trims and lowercases public names, then picks a policy for each one with
// certmagic.MatchWildcard, so a wildcard or differently cased subject covers
// it too. A catch-all policy names no subjects and so never matches.
func automationPolicyCoversName(automation *caddytls.AutomationConfig, publicName string) bool {
	if automation == nil {
		return false
	}
	name := strings.ToLower(strings.TrimSpace(publicName))
	return slices.ContainsFunc(automation.Policies, func(ap *caddytls.AutomationPolicy) bool {
		return slices.ContainsFunc(ap.SubjectsRaw, func(subj string) bool {
			return certmagic.MatchWildcard(name, subj)
		})
	})
}

// hasGlobalACMEDefaults reports whether any global option is set that an
// automation policy without issuers of its own would later be filled in with.
// A policy is worth creating for a subject when this is true, even if the
// policy is otherwise empty at the time it is made.
func hasGlobalACMEDefaults(options map[string]any) bool {
	_, hasACMEDNS := options["acme_dns"] // can be set to nil (to use globally-defined "dns" value instead), but it is still set
	return options["email"] != nil ||
		options["acme_ca"] != nil ||
		options["acme_ca_root"] != nil ||
		hasACMEDNS ||
		options["acme_eab"] != nil ||
		options["preferred_chains"] != nil
}

// newBaseAutomationPolicy returns a new TLS automation policy that gets
// its values from the global options map. It should be used as the base
// for any other automation policies. A nil policy (and no error) will be
// returned if there are no default/global options. However, if always is
// true, a non-nil value will always be returned (unless there is an error).
func newBaseAutomationPolicy(
	options map[string]any,
	_ []caddyconfig.Warning,
	always bool,
) (*caddytls.AutomationPolicy, error) {
	issuers, hasIssuers := options["cert_issuer"]
	_, hasLocalCerts := options["local_certs"]
	keyType, hasKeyType := options["key_type"]
	ocspStapling, hasOCSPStapling := options["ocsp_stapling"]
	renewalWindowRatio, hasRenewalWindowRatio := options["renewal_window_ratio"]
	hasGlobalAutomationOpts := hasIssuers || hasLocalCerts || hasKeyType || hasOCSPStapling || hasRenewalWindowRatio

	globalACMECA := options["acme_ca"]
	globalACMECARoot := options["acme_ca_root"]
	_, globalACMEDNS := options["acme_dns"] // can be set to nil (to use globally-defined "dns" value instead), but it is still set
	globalACMEEAB := options["acme_eab"]
	globalPreferredChains := options["preferred_chains"]
	hasGlobalACMEDefaults := globalACMECA != nil || globalACMECARoot != nil || globalACMEDNS || globalACMEEAB != nil || globalPreferredChains != nil

	// if there are no global options related to automation policies
	// set, then we can just return right away
	if !hasGlobalAutomationOpts && !hasGlobalACMEDefaults {
		if always {
			return new(caddytls.AutomationPolicy), nil
		}
		return nil, nil
	}

	ap := new(caddytls.AutomationPolicy)
	if hasKeyType {
		ap.KeyType = keyType.(string)
	}

	if hasIssuers && hasLocalCerts {
		return nil, fmt.Errorf("global options are ambiguous: local_certs is confusing when combined with cert_issuer, because local_certs is also a specific kind of issuer")
	}

	if hasIssuers {
		ap.Issuers = issuers.([]certmagic.Issuer)
	} else if hasLocalCerts {
		ap.Issuers = []certmagic.Issuer{new(caddytls.InternalIssuer)}
	}

	if hasGlobalACMEDefaults {
		for i := range ap.Issuers {
			if err := fillInGlobalACMEDefaults(ap.Issuers[i], options); err != nil {
				return nil, fmt.Errorf("filling in global issuer defaults for issuer %d: %v", i, err)
			}
		}
	}

	if hasOCSPStapling {
		ocspConfig := ocspStapling.(certmagic.OCSPConfig)
		ap.DisableOCSPStapling = ocspConfig.DisableStapling
		ap.OCSPOverrides = ocspConfig.ResponderOverrides
	}

	if hasRenewalWindowRatio {
		ap.RenewalWindowRatio = renewalWindowRatio.(float64)
	}

	return ap, nil
}

// consolidateAutomationPolicies combines automation policies that are the same,
// for a cleaner overall output.
func consolidateAutomationPolicies(aps []*caddytls.AutomationPolicy) []*caddytls.AutomationPolicy {
	// sort from most specific to least specific; we depend on this ordering
	sort.SliceStable(aps, func(i, j int) bool {
		if automationPolicyIsSubset(aps[i], aps[j]) {
			return true
		}
		if automationPolicyIsSubset(aps[j], aps[i]) {
			return false
		}
		return len(aps[i].SubjectsRaw) > len(aps[j].SubjectsRaw)
	})

	emptyAPCount := 0
	origLenAPs := len(aps)
	// compute the number of empty policies (disregarding subjects) - see #4128
	// while we're at it,
	emptyAP := new(caddytls.AutomationPolicy)
	for i := 0; i < len(aps); i++ {
		emptyAP.SubjectsRaw = aps[i].SubjectsRaw
		emptyAP.ManagersRaw = nil
		if reflect.DeepEqual(aps[i], emptyAP) {
			// AP is empty
			emptyAPCount++

			// see if this AP shadows something later
			shadowIdx := automationPolicyShadows(i, aps)
			emptyAP.SubjectsRaw = nil
			if shadowIdx >= 0 {
				emptyAP.SubjectsRaw = aps[shadowIdx].SubjectsRaw
				// allow the later policy, which is likely for a wildcard, to have cert
				// managers ("get_certificate"), since wildcards now cover specific
				// subdomains by default, when configured (see discussion in #7559)
				emptyAP.ManagersRaw = aps[shadowIdx].ManagersRaw
			}

			// if this is the last AP, we can delete it, since auto-https should
			// pick it up; if it shadows something later that is also empty, we
			// can similarly delete this; but if it shadows something that is NOT
			// empty, we must not delete it since the shadowing has a purpose
			if i == len(aps)-1 || (shadowIdx >= 0 && reflect.DeepEqual(aps[shadowIdx], emptyAP)) {
				aps = slices.Delete(aps, i, i+1)
				i--
			}
		}
	}
	// If all policies are empty, we can return nil, as there is no need to set any policy
	if emptyAPCount == origLenAPs {
		return nil
	}

	// remove or combine duplicate policies
outer:
	for i := 0; i < len(aps); i++ {
		// compare only with next policies; we sorted by specificity so we must not delete earlier policies
		for j := i + 1; j < len(aps); j++ {
			// if they're exactly equal in every way, just keep one of them
			if reflect.DeepEqual(aps[i], aps[j]) {
				aps = slices.Delete(aps, j, j+1)
				// must re-evaluate current i against next j; can't skip it!
				// even if i decrements to -1, will be incremented to 0 immediately
				i--
				continue outer
			}

			// if the policy is the same, we can keep just one, but we have
			// to be careful which one we keep; if only one has any hostnames
			// defined, then we need to keep the one without any hostnames,
			// otherwise the one without any subjects (a catch-all) would be
			// eaten up by the one with subjects; and if both have subjects, we
			// need to combine their lists
			if automationPoliciesHaveSameIssuers(aps[i], aps[j]) &&
				reflect.DeepEqual(aps[i].ManagersRaw, aps[j].ManagersRaw) &&
				bytes.Equal(aps[i].StorageRaw, aps[j].StorageRaw) &&
				aps[i].MustStaple == aps[j].MustStaple &&
				aps[i].KeyType == aps[j].KeyType &&
				aps[i].OnDemand == aps[j].OnDemand &&
				aps[i].ReusePrivateKeys == aps[j].ReusePrivateKeys &&
				aps[i].RenewalWindowRatio == aps[j].RenewalWindowRatio {
				if len(aps[i].SubjectsRaw) > 0 && len(aps[j].SubjectsRaw) == 0 {
					// later policy (at j) has no subjects ("catch-all"), so we can
					// remove the identical-but-more-specific policy that comes first
					// AS LONG AS it is not shadowed by another policy before it; e.g.
					// if policy i is for example.com, policy i+1 is '*.com', and policy
					// j is catch-all, we cannot remove policy i because that would
					// cause example.com to be served by the less specific policy for
					// '*.com', which might be different (yes we've seen this happen)
					if automationPolicyShadows(i, aps) >= j {
						aps = slices.Delete(aps, i, i+1)
						i--
						continue outer
					}
				} else if !automationPolicyMergeShadows(i, j, aps) {
					// merge only if it won't change which policy handles a name
					// avoid repeated subjects
					for _, subj := range aps[j].SubjectsRaw {
						if !slices.Contains(aps[i].SubjectsRaw, subj) {
							aps[i].SubjectsRaw = append(aps[i].SubjectsRaw, subj)
						}
					}
					aps = slices.Delete(aps, j, j+1)
					j--
				}
			}
		}
	}

	return aps
}

// automationPolicyIsSubset returns true if a's subjects are a subset
// of b's subjects.
func automationPolicyIsSubset(a, b *caddytls.AutomationPolicy) bool {
	if len(b.SubjectsRaw) == 0 {
		return true
	}
	if len(a.SubjectsRaw) == 0 {
		return false
	}
	for _, aSubj := range a.SubjectsRaw {
		inSuperset := slices.ContainsFunc(b.SubjectsRaw, func(bSubj string) bool {
			return certmagic.MatchWildcard(aSubj, bSubj)
		})
		if !inSuperset {
			return false
		}
	}
	return true
}

// automationPolicyShadows returns the index of a policy that aps[i] shadows;
// in other words, for all policies after position i, if that policy covers
// the same subjects but is less specific, that policy's position is returned,
// or -1 if no shadowing is found. For example, if policy i is for
// "foo.example.com" and policy i+2 is for "*.example.com", then i+2 will be
// returned, since that policy is shadowed by i, which is in front.
func automationPolicyShadows(i int, aps []*caddytls.AutomationPolicy) int {
	for j := i + 1; j < len(aps); j++ {
		if automationPolicyIsSubset(aps[i], aps[j]) {
			return j
		}
	}
	return -1
}

// automationPolicyMergeShadows returns true if merging aps[j] into aps[i]
// (where i < j) would change which policy handles a name. This happens
// when a subject of a policy between i and j overlaps with a subject of
// aps[j], in either direction.
//
// For example, say the policies are for "example.com" (i),
// "foo.example.com" (i+1), and "*.example.com" (j). Merging j into i moves
// "*.example.com" before the i+1 policy. Then the wildcard matches
// "foo.example.com" first, and the i+1 policy is never used.
//
// The reverse case matters too. If the wildcard is in i+1 and the name is
// in j, merging moves the name before the wildcard, and its policy changes.
// A merge should not change the result, so it is skipped here as well.
//
// This uses certmagic.MatchWildcard, which the TLS app also uses to pick
// a policy for a name.
func automationPolicyMergeShadows(i, j int, aps []*caddytls.AutomationPolicy) bool {
	for k := i + 1; k < j; k++ {
		for _, kSubj := range aps[k].SubjectsRaw {
			for _, jSubj := range aps[j].SubjectsRaw {
				if certmagic.MatchWildcard(kSubj, jSubj) ||
					certmagic.MatchWildcard(jSubj, kSubj) {
					return true
				}
			}
		}
	}
	return false
}

// subjectQualifiesForPublicCert is like certmagic.SubjectQualifiesForPublicCert() except
// that this allows domains with multiple wildcard levels like '*.*.example.com' to qualify
// if the automation policy has OnDemand enabled (i.e. this function is more lenient).
//
// IP subjects are considered as non-qualifying for public certs. Technically, there are
// now public ACME CAs as well as non-ACME CAs that issue IP certificates. But this function
// is used solely for implicit automation (defaults), where it gets really complicated to
// keep track of which issuers support IP certificates in which circumstances. Currently,
// issuers that support IP certificates are very few, and all require some sort of config
// from the user anyway (such as an account credential). Since we cannot implicitly and
// automatically get public IP certs without configuration from the user, we treat IPs as
// not qualifying for public certificates. Users should expressly configure an issuer
// that supports IP certs for that purpose.
func subjectQualifiesForPublicCert(ap *caddytls.AutomationPolicy, subj string) bool {
	return !certmagic.SubjectIsIP(subj) &&
		!certmagic.SubjectIsInternal(subj) &&
		(strings.Count(subj, "*.") < 2 || ap.OnDemand)
}

func automationPoliciesHaveSameIssuers(a, b *caddytls.AutomationPolicy) bool {
	if reflect.DeepEqual(a.IssuersRaw, b.IssuersRaw) {
		return automationPoliciesHaveCompatibleImplicitIssuers(a, b)
	}
	return automationPolicyUsesDefaultInternalIssuer(a) && automationPolicyUsesDefaultInternalIssuer(b)
}

func automationPolicyUsesDefaultInternalIssuer(ap *caddytls.AutomationPolicy) bool {
	if len(ap.IssuersRaw) == 0 && len(ap.Issuers) == 0 {
		return automationPolicyImplicitIssuerClass(ap) == "internal"
	}
	return len(ap.IssuersRaw) == 1 &&
		len(ap.Issuers) == 0 &&
		string(bytes.TrimSpace(ap.IssuersRaw[0])) == `{"module":"internal"}`
}

// automationPoliciesHaveCompatibleImplicitIssuers returns whether two policies
// without explicit issuers can be consolidated without changing default issuer
// selection for their subjects.
func automationPoliciesHaveCompatibleImplicitIssuers(a, b *caddytls.AutomationPolicy) bool {
	if len(a.IssuersRaw) > 0 || len(a.Issuers) > 0 ||
		len(b.IssuersRaw) > 0 || len(b.Issuers) > 0 {
		return true
	}

	aClass := automationPolicyImplicitIssuerClass(a)
	bClass := automationPolicyImplicitIssuerClass(b)
	return aClass == "catch-all" || bClass == "catch-all" || aClass == bClass
}

func automationPolicyImplicitIssuerClass(ap *caddytls.AutomationPolicy) string {
	if len(ap.SubjectsRaw) == 0 {
		return "catch-all"
	}

	hasPublic := slices.ContainsFunc(ap.SubjectsRaw, func(subj string) bool {
		return subjectQualifiesForPublicCert(ap, subj)
	})
	hasInternal := slices.ContainsFunc(ap.SubjectsRaw, func(subj string) bool {
		return !subjectQualifiesForPublicCert(ap, subj)
	})

	switch {
	case hasPublic && hasInternal:
		return "mixed"
	case hasPublic:
		return "public"
	default:
		return "internal"
	}
}

// automationPolicyHasAllPublicNames returns true if all the names on the policy
// do NOT qualify for public certs OR are tailscale domains.
func automationPolicyHasAllPublicNames(ap *caddytls.AutomationPolicy) bool {
	return !slices.ContainsFunc(ap.SubjectsRaw, func(i string) bool {
		return !subjectQualifiesForPublicCert(ap, i) || isTailscaleDomain(i)
	})
}

func isTailscaleDomain(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), ".ts.net")
}
