import { api } from './client';
import type {
	EmailAccount,
	EmailForwarder,
	DkimStatus,
	CreateEmailAccountRequest,
	UpdateEmailAccountRequest,
	CreateForwarderRequest
} from '$lib/types';

export const emailApi = {
	// Email accounts
	listAccounts: (domainId: string) =>
		api.get<EmailAccount[]>(`/domains/${domainId}/email/accounts`),

	getAccount: (domainId: string, emailId: string) =>
		api.get<EmailAccount>(`/domains/${domainId}/email/accounts/${emailId}`),

	createAccount: (domainId: string, data: CreateEmailAccountRequest) =>
		api.post<EmailAccount>(`/domains/${domainId}/email/accounts`, data),

	updateAccount: (domainId: string, emailId: string, data: UpdateEmailAccountRequest) =>
		api.put<EmailAccount>(`/domains/${domainId}/email/accounts/${emailId}`, data),

	deleteAccount: (domainId: string, emailId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/email/accounts/${emailId}`),

	/**
	 * One-click webmail: a single-use link (60 s) to
	 * `https://webmail.<zone>/webmail/sso#<token>`. 403 not allowed, 409 mailbox disabled.
	 */
	webmailLogin: (domainId: string, emailId: string) =>
		api.post<{ url: string }>(`/domains/${domainId}/email/accounts/${emailId}/webmail-login`, {}),

	// Email forwarders
	listForwarders: (domainId: string) =>
		api.get<EmailForwarder[]>(`/domains/${domainId}/email/forwarders`),

	createForwarder: (domainId: string, data: CreateForwarderRequest) =>
		api.post<EmailForwarder>(`/domains/${domainId}/email/forwarders`, data),

	deleteForwarder: (domainId: string, fwdId: string) =>
		api.del<{ deleted: boolean }>(`/domains/${domainId}/email/forwarders/${fwdId}`),

	// DKIM
	getDkim: (domainId: string) => api.get<DkimStatus>(`/domains/${domainId}/email/dkim`),

	generateDkim: (domainId: string) => api.post<DkimStatus>(`/domains/${domainId}/email/dkim`)
};
