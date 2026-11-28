export function formatBytes(bytes: number): string {
	if (bytes <= 0) return '0 B';
	const k = 1024;
	const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
	const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
	return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}

export function formatMB(mb: number): string {
	if (mb < 1024) return `${mb} MB`;
	// "10 GB", not "10.0 GB".
	const one = (n: number) => String(Number(n.toFixed(1)));
	if (mb < 1024 * 1024) return `${one(mb / 1024)} GB`;
	return `${one(mb / (1024 * 1024))} TB`;
}

export function relativeTime(dateStr: string): string {
	const date = new Date(dateStr);
	const now = new Date();
	const diff = now.getTime() - date.getTime();

	// Handle future dates (e.g., expires_at)
	if (diff < 0) {
		const absDiff = Math.abs(diff);
		const seconds = Math.floor(absDiff / 1000);
		const minutes = Math.floor(seconds / 60);
		const hours = Math.floor(minutes / 60);
		const days = Math.floor(hours / 24);

		if (days > 30) return date.toLocaleDateString();
		if (days > 0) return `in ${days}d`;
		if (hours > 0) return `in ${hours}h`;
		if (minutes > 0) return `in ${minutes}m`;
		return 'in a moment';
	}

	const seconds = Math.floor(diff / 1000);
	const minutes = Math.floor(seconds / 60);
	const hours = Math.floor(minutes / 60);
	const days = Math.floor(hours / 24);

	if (days > 30) return date.toLocaleDateString();
	if (days > 0) return `${days}d ago`;
	if (hours > 0) return `${hours}h ago`;
	if (minutes > 0) return `${minutes}m ago`;
	return 'just now';
}

export function formatNumber(n: number): string {
	if (n >= 1000000) return `${(n / 1000000).toFixed(1)}M`;
	if (n >= 1000) return `${(n / 1000).toFixed(1)}K`;
	return String(n);
}

export function permissionToOctal(perm: string): string {
	// Strip file-type prefix if present (e.g., "-rwxr-xr-x" -> "rwxr-xr-x")
	const p = perm.length === 10 ? perm.slice(1) : perm;
	if (p.length < 9) return '000';

	let octal = '';
	for (let i = 0; i < 3; i++) {
		const chunk = p.slice(i * 3, (i + 1) * 3);
		let val = 0;
		if (chunk[0] === 'r') val += 4;
		if (chunk[1] === 'w') val += 2;
		if (chunk[2] === 'x' || chunk[2] === 's' || chunk[2] === 't') val += 1;
		octal += val;
	}
	return octal;
}
