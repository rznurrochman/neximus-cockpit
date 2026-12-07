export type SslOpt = { issue: boolean; challenge: 'http01' | 'dns01'; cf_config_id: number | null };
export type DnsOpt = { enabled: boolean; cf_config_id: number | null; proxied: boolean };

export function defaultSsl(): SslOpt {
	return { issue: true, challenge: 'http01', cf_config_id: null };
}
export function defaultDns(): DnsOpt {
	return { enabled: false, cf_config_id: null, proxied: false };
}
/** Request fields for the SSL/DNS options. */
export function sslDnsBody(ssl: SslOpt, dns: DnsOpt) {
	const b: Record<string, unknown> = {};
	if (ssl.issue) b.ssl = { issue: true, challenge: ssl.challenge, cf_config_id: ssl.challenge === 'dns01' ? ssl.cf_config_id : null };
	// cf_config_id 0 = let the server find the Cloudflare account whose zone holds each domain (phase 12, F7)
	if (dns.enabled && dns.cf_config_id !== null && dns.cf_config_id !== undefined) b.dns = { cf_config_id: dns.cf_config_id, proxied: dns.proxied };
	return b;
}
