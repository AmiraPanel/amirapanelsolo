// Countries of IP addresses for the admin security pages (ported from Amira
// Pro). Lookups are batched (one request for every address rendered in the
// same tick) and cached for the page session; the server answers from its
// own GeoIP database, so no address leaves the server.
import { securityApi } from '$lib/api/security';
import type { GeoCountry } from '$lib/types';

/** Largest batch POST /admin/security/geoip accepts. */
const MAX_BATCH = 500;

class GeoIp {
	/** ip -> country (null: private, unknown, or no database). */
	countries = $state<Record<string, GeoCountry | null>>({});
	available = $state(true);
	attribution = $state('IP geolocation by DB-IP');
	attributionUrl = $state('https://db-ip.com');

	#pending = new Set<string>();
	#requested = new Set<string>();
	#timer: ReturnType<typeof setTimeout> | null = null;

	/** The country of `ip` once known; asks the server on first use. */
	country(ip: string): GeoCountry | null | undefined {
		if (ip in this.countries) return this.countries[ip];
		this.request([ip]);
		return undefined;
	}

	/** Record countries the server already sent (threat map). */
	remember(entries: { ip: string; country: GeoCountry | null }[]) {
		const next = { ...this.countries };
		for (const { ip, country } of entries) {
			next[ip] = country;
			this.#requested.add(ip);
		}
		this.countries = next;
	}

	request(ips: string[]) {
		for (const ip of ips) {
			if (!ip || this.#requested.has(ip)) continue;
			this.#requested.add(ip);
			this.#pending.add(ip);
		}
		if (this.#pending.size && !this.#timer) {
			this.#timer = setTimeout(() => this.#flush(), 30);
		}
	}

	async #flush() {
		this.#timer = null;
		const batch = [...this.#pending].slice(0, MAX_BATCH);
		batch.forEach((ip) => this.#pending.delete(ip));
		if (this.#pending.size) this.#timer = setTimeout(() => this.#flush(), 30);
		try {
			const res = await securityApi.geoip(batch);
			this.countries = { ...this.countries, ...res.countries };
			this.available = res.available;
			this.attribution = res.attribution;
			this.attributionUrl = res.attribution_url;
		} catch {
			// The API is down or refused the batch: show addresses without flags.
			const next = { ...this.countries };
			batch.forEach((ip) => (next[ip] = null));
			this.countries = next;
		}
	}
}

export const geoip = new GeoIp();
