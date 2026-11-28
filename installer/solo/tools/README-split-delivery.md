# Split delivery (domain MX at another provider, a few mailboxes here)

Used on the AmiraTech mail server (mail.example.com) for `example.la`: the MX stays
Google Workspace; Google forwards selected addresses (e.g. `support@example.la`) to
this server; mail this server sends to any *other* `example.la` address goes back to
Google instead of bouncing as "user unknown".

Install (as root on the Solo box):

    install -m 755 installer/solo/tools/amira-split-transport /usr/local/sbin/
    printf '%s\n' 'example.la [aspmx.l.google.com]:25' >> /etc/postfix/split_domains
    # systemd path unit re-runs the generator whenever Solo rebuilds virtual_mailbox_maps
    #   amira-split-transport.path  PathChanged=/etc/postfix/virtual_mailbox_maps.db, /etc/postfix/split_domains
    #   amira-split-transport.service  ExecStart=/usr/local/sbin/amira-split-transport
    postconf -e 'transport_maps = hash:/etc/postfix/transport_split'

Add the domain in Solo as an **addon** domain with Cloudflare auto-setup paused
(`global_cf_config.auto_setup_on_create`), otherwise Solo repoints the domain's
website records in Cloudflare at the mail server. DNS: SPF must include both the
provider and this server; publish this server's DKIM under `default._domainkey`
(Google uses `google._domainkey`, no clash).

TODO (product): make "external MX / split delivery" a first-class Solo domain
option instead of this helper.
