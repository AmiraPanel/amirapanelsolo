<script lang="ts">
	const DEMO_BUILD = import.meta.env.VITE_DEMO === '1';
	import { branding } from '$lib/stores/branding';
	import { pageTitle } from '$lib/utils/title';
	import { onMount } from 'svelte';
	import { toast } from 'svelte-sonner';
	import { UserCog, Shield, BarChart3, Save, QrCode, ShieldCheck, ShieldOff, Monitor, Trash2 } from '@lucide/svelte';
	import { auth, type User } from '$lib/stores/auth';
	import { api } from '$lib/api/client';
	import PasskeysCard from '$lib/components/account/passkeys-card.svelte';
	import { sessionsApi, type Session } from '$lib/api/sessions';
	import PageHeader from '$lib/components/common/page-header.svelte';
	import { Button } from '$lib/components/ui/button';
	import { Input } from '$lib/components/ui/input';
	import PasswordInput from '$lib/components/common/password-input.svelte';
	import { Label } from '$lib/components/ui/label';
	import { Skeleton } from '$lib/components/ui/skeleton';
	import { cn } from '$lib/utils';
	import * as Card from '$lib/components/ui/card';
	import * as Tabs from '$lib/components/ui/tabs';
	import * as Table from '$lib/components/ui/table';

	let activeTab = $state('profile');
	let loading = $state(true);
	let saving = $state(false);
	let currentUser: User | null = $state(null);

	// Profile
	let profileEmail = $state('');
	// Required by the backend when the email changes (account-takeover guard).
	let emailChangePassword = $state('');
	let profileUsername = $state('');
	let profileData = $state<Record<string, unknown>>({});

	// Security
	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let totpEnabled = $state(false);
	let totpSetupData = $state<{ secret: string; qr_uri: string } | null>(null);
	/**
	 * TOTP QR rendered locally from the otpauth:// URI — the secret must never
	 * leave this browser, so no third-party QR image service.
	 */
	let totpQrDataUrl = $state<string | null>(null);
	let totpQrError = $state(false);

	$effect(() => {
		const uri = totpSetupData?.qr_uri;
		totpQrError = false;
		if (!uri) {
			totpQrDataUrl = null;
			return;
		}
		let cancelled = false;
		(async () => {
			try {
				const { default: QRCode } = await import('qrcode');
				const url = await QRCode.toDataURL(uri, {
					width: 256,
					margin: 1,
					errorCorrectionLevel: 'M'
				});
				if (!cancelled) totpQrDataUrl = url;
			} catch {
				if (!cancelled) {
					totpQrDataUrl = null;
					totpQrError = true;
				}
			}
		})();
		return () => {
			cancelled = true;
		};
	});
	let totpCode = $state('');
	let totpSaving = $state(false);
	let totpDisablePassword = $state('');
	/** The current password, asked before a first 2FA setup. */
	let totpSetupPassword = $state('');
	let totpDisableCode = $state('');

	// Usage
	interface UsageItem {
		used: number;
		limit: number;
	}
	let usage = $state<{
		domains: UsageItem;
		email_accounts: UsageItem;
		databases: UsageItem;
		disk_mb: UsageItem;
		bandwidth_mb: UsageItem;
		plan_name: string | null;
	} | null>(null);

	// Sessions
	let sessions = $state<Session[]>([]);
	let sessionsLoading = $state(false);
	let sessionsLoaded = $state(false);
	let revokingId = $state<string | null>(null);
	let revokingAll = $state(false);

	async function loadSessions() {
		if (sessionsLoaded) return;
		sessionsLoading = true;
		try {
			sessions = await sessionsApi.list();
			sessionsLoaded = true;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load sessions');
		} finally {
			sessionsLoading = false;
		}
	}

	async function handleRevokeSession(tokenId: string) {
		revokingId = tokenId;
		try {
			await sessionsApi.revoke(tokenId);
			sessions = sessions.filter((s) => s.id !== tokenId);
			toast.success('Session revoked');
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to revoke session');
		} finally {
			revokingId = null;
		}
	}

	async function handleRevokeAllSessions() {
		revokingAll = true;
		try {
			const result = await sessionsApi.revokeAll();
			sessions = [];
			toast.success(`Revoked ${result.revoked_count} session(s)`);
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to revoke sessions');
		} finally {
			revokingAll = false;
		}
	}

	// Load sessions when tab switches to "sessions"
	$effect(() => {
		if (activeTab === 'sessions') {
			loadSessions();
		}
	});

	$effect(() => {
		const unsub = auth.subscribe((state) => {
			currentUser = state.user;
		});
		return unsub;
	});

	onMount(async () => {
		try {
			const [profile, usageData] = await Promise.all([
				api.get<Record<string, unknown>>('/auth/me'),
				api.get<typeof usage>('/auth/me/usage')
			]);
			profileData = profile;
			profileEmail = (profile.email as string) ?? '';
			profileUsername = (profile.username as string) ?? '';
			totpEnabled = (profile.totp_enabled as boolean) ?? false;
			usage = usageData;
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to load profile');
		} finally {
			loading = false;
		}
	});

	async function handleSaveProfile() {
		saving = true;
		try {
			const updates: Record<string, string> = {};
			if (profileEmail !== profileData.email) updates.email = profileEmail;
			if (Object.keys(updates).length === 0) {
				toast.info('No changes to save');
				saving = false;
				return;
			}
			if (updates.email) {
				if (!emailChangePassword) {
					toast.error('Enter your current password to change the email address');
					saving = false;
					return;
				}
				updates.current_password = emailChangePassword;
			}
			await api.put('/auth/me', updates);
			toast.success('Profile updated');
			emailChangePassword = '';
			auth.checkAuth();
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to update profile');
		} finally {
			saving = false;
		}
	}

	async function handleChangePassword() {
		if (!currentPassword) {
			toast.error('Current password is required');
			return;
		}
		if (newPassword.length < 8) {
			toast.error('Password must be at least 8 characters');
			return;
		}
		if (newPassword !== confirmPassword) {
			toast.error('Passwords do not match');
			return;
		}
		saving = true;
		try {
			await api.put('/auth/me', { current_password: currentPassword, password: newPassword });
			toast.success('Password changed');
			currentPassword = '';
			newPassword = '';
			confirmPassword = '';
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to change password');
		} finally {
			saving = false;
		}
	}

	async function handleSetupTotp() {
		totpSaving = true;
		try {
			const data = await api.post<{ secret: string; qr_uri: string }>('/auth/totp/setup', {
				current_password: totpSetupPassword
			});
			totpSetupData = data;
			totpSetupPassword = '';
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to start 2FA setup');
		} finally {
			totpSaving = false;
		}
	}

	async function handleVerifyTotp() {
		if (totpCode.length !== 6) {
			toast.error('Enter a 6-digit code');
			return;
		}
		totpSaving = true;
		try {
			await api.post('/auth/totp/verify', { code: totpCode });
			toast.success('2FA enabled');
			totpEnabled = true;
			totpSetupData = null;
			totpCode = '';
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Invalid code');
		} finally {
			totpSaving = false;
		}
	}

	async function handleDisableTotp() {
		if (!totpDisablePassword || totpDisableCode.length !== 6) {
			toast.error('Enter your current password and 6-digit authenticator code');
			return;
		}
		totpSaving = true;
		try {
			await api.del('/auth/totp', {
				current_password: totpDisablePassword,
				code: totpDisableCode
			});
			toast.success('2FA disabled');
			totpEnabled = false;
			totpDisablePassword = '';
			totpDisableCode = '';
		} catch (err) {
			toast.error(err instanceof Error ? err.message : 'Failed to disable 2FA');
		} finally {
			totpSaving = false;
		}
	}

	function getUsagePercent(item: UsageItem): number {
		if (item.limit <= 0) return 0;
		return Math.min(100, Math.round((item.used / item.limit) * 100));
	}

	function getBarColor(pct: number): string {
		if (pct < 50) return 'bg-emerald-500';
		if (pct < 80) return 'bg-amber-500';
		return 'bg-red-500';
	}
</script>

<svelte:head>
	<title>{pageTitle('Account Settings', $branding.panel_name)}</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader title="Account Settings" description="Manage your profile, security, and view resource usage." />

	{#if loading}
		<Skeleton class="h-96 w-full" />
	{:else}
		<Tabs.Root bind:value={activeTab}>
			<Tabs.List>
				<Tabs.Trigger value="profile">Profile</Tabs.Trigger>
				<Tabs.Trigger value="security">Security</Tabs.Trigger>
				<Tabs.Trigger value="usage">Usage</Tabs.Trigger>
				<Tabs.Trigger value="sessions">Sessions</Tabs.Trigger>
			</Tabs.List>

			<!-- Profile Tab -->
			<Tabs.Content value="profile">
				<Card.Root>
					<Card.Header>
						<Card.Title>Profile Information</Card.Title>
						<Card.Description>Your account details</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-4">
						<div class="space-y-2">
							<Label for="username">Username</Label>
							<Input id="username" value={profileUsername} disabled />
							<p class="text-xs text-muted-foreground">Username cannot be changed</p>
						</div>
						<div class="space-y-2">
							<Label for="email">Email</Label>
							<Input id="email" type="email" bind:value={profileEmail} />
						</div>
						{#if profileEmail !== profileData.email}
							<div class="space-y-2">
								<Label for="email-change-password">Current password</Label>
								<Input
									id="email-change-password"
									type="password"
									autocomplete="current-password"
									bind:value={emailChangePassword}
								/>
								<p class="text-xs text-muted-foreground">Required to change your email address.</p>
							</div>
						{/if}
						{#if profileData.system_username}
							<div class="space-y-2">
								<Label>System Username</Label>
								<Input value={profileData.system_username as string} disabled />
							</div>
						{/if}
						{#if profileData.home_directory}
							<div class="space-y-2">
								<Label>Home Directory</Label>
								<Input value={profileData.home_directory as string} disabled />
							</div>
						{/if}
					</Card.Content>
					<Card.Footer>
						<Button onclick={handleSaveProfile} disabled={saving}>
							<Save class="mr-2 h-4 w-4" />
							{saving ? 'Saving...' : 'Save Profile'}
						</Button>
					</Card.Footer>
				</Card.Root>
			</Tabs.Content>

			<!-- Security Tab -->
			<Tabs.Content value="security">
				<div class="space-y-6">
					<!-- Change Password -->
					<Card.Root>
						<Card.Header>
							<Card.Title>Change Password</Card.Title>
							<Card.Description>Update your account password</Card.Description>
						</Card.Header>
						<Card.Content class="space-y-4">
							<div class="space-y-2">
								<Label for="current-password">Current Password</Label>
								<Input id="current-password" type="password" bind:value={currentPassword} placeholder="Enter current password" />
							</div>
							<div class="space-y-2">
								<Label for="new-password">New Password</Label>
								<PasswordInput id="new-password" bind:value={newPassword} placeholder="Minimum 8 characters" />
							</div>
							<div class="space-y-2">
								<Label for="confirm-password">Confirm Password</Label>
								<Input id="confirm-password" type="password" bind:value={confirmPassword} placeholder="Repeat password" />
							</div>
						</Card.Content>
						<Card.Footer>
							<Button onclick={handleChangePassword} disabled={saving || !newPassword}>
								{saving ? 'Changing...' : 'Change Password'}
							</Button>
						</Card.Footer>
					</Card.Root>

					<!-- Two-Factor Authentication -->
					<Card.Root>
						<Card.Header>
							<Card.Title class="flex items-center gap-2">
								<Shield class="h-5 w-5" />
								Two-Factor Authentication
							</Card.Title>
							<Card.Description>
								{totpEnabled ? '2FA is currently enabled on your account.' : 'Add an extra layer of security to your account.'}
							</Card.Description>
						</Card.Header>
						<Card.Content>
							{#if totpEnabled && !totpSetupData}
								<div class="space-y-4">
									<div class="flex items-center gap-3">
										<ShieldCheck class="h-8 w-8 text-emerald-500" />
										<div>
											<p class="font-medium">2FA is enabled</p>
											<p class="text-sm text-muted-foreground">Your account is protected with TOTP</p>
										</div>
									</div>
									<div class="grid gap-3 sm:grid-cols-2">
										<div class="space-y-2">
											<Label for="totp-disable-password">Current password</Label>
											<Input id="totp-disable-password" type="password" bind:value={totpDisablePassword} autocomplete="current-password" />
										</div>
										<div class="space-y-2">
											<Label for="totp-disable-code">Authenticator code</Label>
											<Input id="totp-disable-code" bind:value={totpDisableCode} inputmode="numeric" maxlength={6} placeholder="000000" />
										</div>
									</div>
								</div>
							{:else if totpSetupData}
								<div class="space-y-4">
									<p class="text-sm">Scan this QR code with your authenticator app:</p>
									<div class="flex h-56 items-center justify-center rounded-lg bg-white p-4">
										{#if totpQrDataUrl}
											<img src={totpQrDataUrl} alt="TOTP QR code" class="h-48 w-48" />
										{:else if totpQrError}
											<p class="text-center text-sm text-destructive">
												Could not render the QR code — enter the secret below manually.
											</p>
										{:else}
											<p class="text-sm text-muted-foreground">Generating QR code...</p>
										{/if}
									</div>
									<p class="text-xs text-muted-foreground">
										Or enter this secret manually: <code class="rounded bg-muted px-1 py-0.5">{totpSetupData.secret}</code>
									</p>
									<div class="space-y-2">
										<Label for="totp-code">Verification Code</Label>
										<Input
											id="totp-code"
											bind:value={totpCode}
											placeholder="000000"
											maxlength={6}
											class="font-mono text-center text-lg tracking-widest"
										/>
									</div>
								</div>
							{:else}
								<div class="flex items-center gap-3">
									<ShieldOff class="h-8 w-8 text-muted-foreground" />
									<div>
										<p class="font-medium">2FA is not enabled</p>
										<p class="text-sm text-muted-foreground">Enable 2FA to secure your account</p>
									</div>
								</div>
								<div class="mt-4 space-y-2">
									<Label for="totp-setup-password">Current password</Label>
									<Input id="totp-setup-password" type="password" bind:value={totpSetupPassword} autocomplete="current-password" />
								</div>
							{/if}
						</Card.Content>
						<Card.Footer class="flex gap-2">
							{#if totpEnabled && !totpSetupData}
								<Button variant="destructive" onclick={handleDisableTotp} disabled={totpSaving || !totpDisablePassword || totpDisableCode.length !== 6}>
									{totpSaving ? 'Disabling...' : 'Disable 2FA'}
								</Button>
							{:else if totpSetupData}
								<Button onclick={handleVerifyTotp} disabled={totpSaving || totpCode.length !== 6}>
									{totpSaving ? 'Verifying...' : 'Verify & Enable'}
								</Button>
								<Button variant="outline" onclick={() => (totpSetupData = null)}>Cancel</Button>
							{:else}
								<Button onclick={handleSetupTotp} disabled={totpSaving || !totpSetupPassword}>
									<QrCode class="mr-2 h-4 w-4" />
									{totpSaving ? 'Setting up...' : 'Setup 2FA'}
								</Button>
							{/if}
						</Card.Footer>
					</Card.Root>

					<!-- Passkeys -->
					{#if !DEMO_BUILD}
						<PasskeysCard />
					{/if}
				</div>
			</Tabs.Content>

			<!-- Usage Tab -->
			<Tabs.Content value="usage">
				<Card.Root>
					<Card.Header>
						<Card.Title class="flex items-center gap-2">
							<BarChart3 class="h-5 w-5" />
							Resource Usage
						</Card.Title>
						<Card.Description>
							{#if usage?.plan_name}
								Current plan: <span class="font-medium">{usage.plan_name}</span>
							{:else}
								No plan assigned
							{/if}
						</Card.Description>
					</Card.Header>
					<Card.Content class="space-y-6">
						{#if usage}
							{@const items = [
								{ label: 'Domains', data: usage.domains, unit: '' },
								{ label: 'Email Accounts', data: usage.email_accounts, unit: '' },
								{ label: 'Databases', data: usage.databases, unit: '' },
								{ label: 'Disk Usage', data: usage.disk_mb, unit: 'MB' },
								{ label: 'Bandwidth', data: usage.bandwidth_mb, unit: 'MB' }
							]}
							{#each items as item (item.label)}
								{@const pct = getUsagePercent(item.data)}
								<div class="space-y-2">
									<div class="flex items-center justify-between text-sm">
										<span class="font-medium">{item.label}</span>
										<span class="text-muted-foreground">
											{item.data.used}{item.unit ? ' ' + item.unit : ''} / {item.data.limit}{item.unit ? ' ' + item.unit : ''}
										</span>
									</div>
									<div class="h-2 w-full overflow-hidden rounded-full bg-secondary">
										<div
											class={cn('h-full rounded-full transition-all', getBarColor(pct))}
											style="width: {pct}%"
										></div>
									</div>
									<div class="text-right text-xs text-muted-foreground">{pct}%</div>
								</div>
							{/each}
						{:else}
							<p class="text-sm text-muted-foreground">Usage data not available</p>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>
			<!-- Sessions Tab -->
			<Tabs.Content value="sessions">
				<Card.Root>
					<Card.Header>
						<div class="flex items-center justify-between">
							<div>
								<Card.Title class="flex items-center gap-2">
									<Monitor class="h-5 w-5" />
									Active Sessions
								</Card.Title>
								<Card.Description>
									Manage your active login sessions across devices
								</Card.Description>
							</div>
							{#if sessions.length > 1}
								<Button
									variant="destructive"
									size="sm"
									onclick={handleRevokeAllSessions}
									disabled={revokingAll}
								>
									{revokingAll ? 'Revoking...' : 'Revoke All Other Sessions'}
								</Button>
							{/if}
						</div>
					</Card.Header>
					<Card.Content>
						{#if sessionsLoading}
							<div class="space-y-3">
								{#each { length: 3 } as _}
									<Skeleton class="h-12 w-full" />
								{/each}
							</div>
						{:else if sessions.length === 0}
							<p class="text-sm text-muted-foreground">No active sessions found.</p>
						{:else}
							<Table.Root>
								<Table.Header>
									<Table.Row>
										<Table.Head>IP Address</Table.Head>
										<Table.Head>User Agent</Table.Head>
										<Table.Head>Created</Table.Head>
										<Table.Head>Last Active</Table.Head>
										<Table.Head class="w-[100px]">Actions</Table.Head>
									</Table.Row>
								</Table.Header>
								<Table.Body>
									{#each sessions as session (session.id)}
										<Table.Row>
											<Table.Cell class="font-mono text-sm">
												{session.ip_address ?? 'Unknown'}
											</Table.Cell>
											<Table.Cell class="max-w-[300px] truncate text-sm text-muted-foreground">
												{session.user_agent ?? 'Unknown'}
											</Table.Cell>
											<Table.Cell class="text-sm">
												{new Date(session.created_at).toLocaleString()}
											</Table.Cell>
											<Table.Cell class="text-sm">
												{session.last_active_at ? new Date(session.last_active_at).toLocaleString() : 'Never'}
											</Table.Cell>
											<Table.Cell>
												<Button
													variant="ghost"
													size="icon"
													onclick={() => handleRevokeSession(session.id)}
													disabled={revokingId === session.id}
												>
													<Trash2 class="h-4 w-4 text-destructive" />
													<span class="sr-only">Revoke session</span>
												</Button>
											</Table.Cell>
										</Table.Row>
									{/each}
								</Table.Body>
							</Table.Root>
						{/if}
					</Card.Content>
				</Card.Root>
			</Tabs.Content>
		</Tabs.Root>
	{/if}
</div>
