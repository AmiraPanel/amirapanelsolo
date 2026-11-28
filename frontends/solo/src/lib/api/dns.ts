import { api } from './client';
import type { DnsRecord, CreateDnsRecordRequest, UpdateDnsRecordRequest } from '$lib/types';

export const dnsApi = {
	list: (domainId: string) => api.get<DnsRecord[]>(`/domains/${domainId}/dns`),

	create: (domainId: string, data: CreateDnsRecordRequest) =>
		api.post<DnsRecord>(`/domains/${domainId}/dns/records`, data),

	update: (domainId: string, recordId: string, data: UpdateDnsRecordRequest) =>
		api.put<DnsRecord>(`/domains/${domainId}/dns/records/${recordId}`, data),

	delete: (domainId: string, recordId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/dns/records/${recordId}`),

	// Server Infrastructure DNS (admin-only)
	listServer: () => api.get<DnsRecord[]>('/admin/dns/server'),

	getServerHostname: () => api.get<{ hostname: string }>('/admin/dns/server/hostname'),

	createServer: (data: CreateDnsRecordRequest) =>
		api.post<DnsRecord>('/admin/dns/server/records', data),

	updateServer: (recordId: string, data: UpdateDnsRecordRequest) =>
		api.put<DnsRecord>(`/admin/dns/server/records/${recordId}`, data),

	deleteServer: (recordId: string) =>
		api.del<{ deleted: boolean }>(`/admin/dns/server/records/${recordId}`)
};
