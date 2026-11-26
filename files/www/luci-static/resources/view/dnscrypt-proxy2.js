'use strict';
'require view';
'require rpc';
'require ui';
'require dom';
'require dnscrypt.stamps as stamps';

function method(name, params) {
	const call = rpc.declare({ object: 'luci.dnscrypt-proxy2', method: name, params, expect: { '': {} }, reject: true });
	return (...args) => call(...args).then(result => {
		if (result.error) throw new Error(result.error);
		return result;
	});
}

const read = method('read', []), status = method('status', []);
const overview = method('overview', []), diagnose = method('diagnose', ['domain', 'type']);
const test = method('test', ['row']), testAll = method('test_all', ['rows']);
const apply = method('apply', ['revision', 'rows', 'settings']), restore = method('restore', ['revision', 'backup_revision']);
const serviceAction = method('service_action', ['action']);
const builtInBootstrap = '9.9.9.9:53';
const packageBootstrap = '9.9.9.11:53, 8.8.8.8:53';
const strategies = {
	p2: 'Default. Randomly pick from the two fastest resolvers.',
	first: 'Use the resolver with the lowest current latency estimate.',
	ph: 'Randomly pick from the fastest half, with at least two choices when available.',
	'p<n>': 'Randomly pick from the fastest N resolvers.',
	random: 'Randomly pick from all resolvers in the candidate list.'
};

function element(tag, attributes, children) {
	return E(tag, attributes, Array.isArray(children) ? children.filter(child => child != null) : children);
}

function button(label, action, options = {}) {
	const { style, disabled, title } = options;
	return element('button', { type: 'button', class: buttonClass(style),
		disabled: disabled || null, title: title || null, click: action }, [label]);
}

function buttonClass(style) {
	return 'cbi-button dcp-button' + (style === 'primary' ? ' cbi-button-action important' :
		style === 'danger' ? ' cbi-button-negative' : '');
}

function field(label, input, hint) {
	const control = element('label', { class: 'dcp-field' }, [element('span', { class: 'dcp-label' }, [label]), input]);
	return hint ? element('div', { class: 'dcp-field' }, [control, element('small', {}, [hint])]) : control;
}

function decoded(stamp) {
	try { return stamps.decode(stamp); } catch (_) { return null; }
}

function formatSelection(rows) {
	return rows.length ? rows.join(', ') : 'Automatic selection';
}

function formatBootstrap(addresses) {
	return addresses === null ? 'Built-in default' : addresses.join(', ') || 'Empty list';
}

function sameResolver(a, b) {
	return a.name === b.name && a.stamp === b.stamp && a.source === b.source;
}

function ipEndpoint(address, defaultPort) {
	const ipv4 = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$/.exec(address);
	const ipv6 = /^\[([0-9a-f:.]+)\](?::(\d{1,5}))?$/i.exec(address) ||
		(address.includes(':') && /^[0-9a-f:.]+$/i.test(address) ? [address, address] : null);
	const match = ipv4 || ipv6;
	const host = match && match[1];
	const port = match && Number(match[2] || defaultPort);
	if (port > 0 && port <= 65535) {
		if (ipv4 && host.split('.').every(part => String(Number(part)) === part && Number(part) <= 255))
			return host + ':' + port;
		if (ipv6) {
			try { return new URL('http://[' + host + ']/').hostname + ':' + port; } catch (_) {}
		}
	}
	throw new Error(defaultPort ?
		'Enter IP addresses with an optional port. Put IPv6 in brackets when specifying a port.' :
		'Enter each DNS listen address as an IPv4 address and port or a bracketed IPv6 address and port.');
}

return view.extend({
	handleSave: null, handleSaveApply: null, handleReset: null,
	load: function() { return read(); },

	render: function(state) {
		this.root = element('div', { class: 'dcp' });
		this.notice = element('div', { class: 'dcp-notice', role: 'status', 'aria-live': 'polite' });
		document.head.appendChild(element('link', { rel: 'stylesheet', href: L.resource('dnscrypt/view.css') }));
		this.install(state);
		this.busy = !!state.job.running;
		this.message = state.job.message || (this.busy ? 'Operation in progress…' : '');
		this.outcome = this.busy ? 'working' : state.job.ok === false ? 'error' : 'success';
		this.draw();
		this.refreshHealth();
		if (this.busy) this.watch(state.job);
		return this.root;
	},

	install: function(state) {
		this.rows = state.rows;
		this.original = JSON.stringify(this.rows);
		this.appliedSettings = state.settings;
		this.listenText = this.originalListen = state.settings.listen_addresses.join(', ');
		this.bootstrapText = this.originalBootstrap = (state.settings.bootstrap_resolvers ?? [builtInBootstrap]).join(', ');
		this.http3 = state.settings.http3;
		const strategy = state.settings.lb_strategy;
		const count = /^p(\d+)$/.exec(strategy);
		this.strategy = !Object.hasOwn(strategies, strategy) && count &&
			Number(count[1]) > 0 && Number(count[1]) <= 2147483647 ? 'p<n>' : strategy;
		this.strategyCount = this.strategy === 'p<n>' ? strategy.slice(1) : '3';
		this.bootstrapFirst = state.bootstrap_first;
		this.legacyBootstrap = state.legacy_bootstrap;
		this.enabled = this.rows.filter(row => row.enabled).map(row => row.name);
		this.revision = state.revision;
		this.backup = state.backup;
		this.tests = state.tests;
	},

	draftSettings: function() {
		const settings = { ...this.appliedSettings, http3: this.http3, lb_strategy: this.strategy };
		if (this.strategy === 'p<n>') {
			const count = Number(this.strategyCount);
			if (!/^\d+$/.test(this.strategyCount) || count < 1 || count > 2147483647)
				throw new Error('Enter a resolver count from 1 to 2147483647.');
			settings.lb_strategy = 'p' + this.strategyCount;
		}
		if (this.listenText !== this.originalListen) {
			const addresses = this.listenText.trim().split(/[\s,]+/).filter(Boolean)
				.map(address => ipEndpoint(address, 0));
			if (!addresses.length || addresses.length > 64) throw new Error('Enter 1 to 64 DNS listen addresses.');
			if (new Set(addresses).size !== addresses.length) throw new Error('DNS listen addresses must be unique.');
			settings.listen_addresses = addresses;
		}
		if (this.bootstrapText !== this.originalBootstrap) {
			const addresses = this.bootstrapText.trim().split(/[\s,]+/).filter(Boolean)
				.map(address => ipEndpoint(address, 53));
			if (addresses.length > 64) throw new Error('Enter up to 64 bootstrap addresses.');
			settings.bootstrap_resolvers = [...new Set(addresses)];
		}
		return settings;
	},

	hasChanges: function() {
		return this.original !== JSON.stringify(this.rows) || this.bootstrapText !== this.originalBootstrap ||
			this.listenText !== this.originalListen || this.http3 !== this.appliedSettings.http3 ||
			(this.strategy === 'p<n>' ? 'p' + this.strategyCount : this.strategy) !== this.appliedSettings.lb_strategy;
	},

	updateActions: function() {
		const changed = this.hasChanges();
		let reason = '';
		try { this.draftSettings(); }
		catch (error) { reason = error.message; }
		if (!reason && this.original !== JSON.stringify(this.rows) && !this.rows.some(row => row.enabled))
			reason = 'Select at least one resolver to apply.';
		this.applyButton.disabled = this.busy || !L.hasViewPermission() || !changed || !!reason;
		this.draftNotice.textContent = reason || (changed ? 'Unsaved changes' : '');
		this.reloadButton.textContent = changed ? 'Discard changes' : 'Refresh';
	},

	refreshHealth: async function() {
		try { this.health = await overview(); }
		catch (_) { this.health = {}; }
		this.draw();
	},

	draw: function() {
		const active = document.activeElement;
		const focusKey = this.root.contains(active) ? active.getAttribute('data-dcp-focus') : null;
		const editable = L.hasViewPermission();
		const blocked = this.busy || !editable;
		const selected = this.rows.filter(row => row.enabled);
		const health = this.health || {};
		const running = !this.health ? 'Checking…' :
			health.running === true ? 'Running' : health.running === false ? 'Stopped' : 'Status unavailable';
		const check = !this.health ? 'Checking…' : health.running === false ? 'Inactive' : health.ok ? 'DNS responding' :
			health.code ? 'DNS · ' + (health.code === 'NOERROR' ? 'No A records' : health.code) : 'DNS check unavailable';

		const header = element('section', { class: 'dcp-overview', 'aria-label': 'DNS service overview' }, [
			element('div', { class: 'dcp-heading' }, [
				element('h2', {}, ['DNSCrypt Proxy 2']),
				element('div', { class: 'dcp-toolbar' }, [
					button('Diagnostics', () => this.diagnostics(), { disabled: blocked }),
					button('Restore previous', () => this.restorePreview(), {
						disabled: blocked || !this.backup,
						title: this.backup ? null : 'Available after a configuration change.'
					})
				])
			]),
			element('div', { class: 'dcp-health' }, [
				element('div', {}, [element('span', { class: 'dcp-card-label' }, ['Service']),
					element('strong', {}, [element('span', { class: 'dcp-dot ' + (health.running === true ? 'dcp-dot-live' :
						health.running === false ? 'dcp-dot-down' : ''), 'aria-hidden': 'true' }), running])]),
				element('div', {}, [element('span', { class: 'dcp-card-label' }, ['Local DNS']),
					element('strong', {}, [check]), health.address ? element('small', {}, [health.address]) : null]),
				element('div', {}, [element('span', { class: 'dcp-card-label' }, ['Applied selection']),
					element('strong', {}, [formatSelection(this.enabled)])])
			]),
			element('div', { class: 'dcp-service-controls' }, [
				element('div', { class: 'dcp-toolbar', role: 'group', 'aria-label': 'Service controls' }, [
					button('Start', () => this.start(serviceAction, ['start'], 'Starting DNSCrypt Proxy…'),
						{ disabled: blocked || health.running !== false }),
					button('Restart', () => this.start(serviceAction, ['restart'], 'Restarting DNSCrypt Proxy…'),
						{ disabled: blocked || health.running !== true }),
					button('Stop', () => this.confirmStop(), { style: 'danger', disabled: blocked || health.running !== true })
				]),
				element('label', { class: 'dcp-toggle' }, [
					element('input', { type: 'checkbox', role: 'switch', checked: health.boot_enabled === true || null,
						disabled: blocked || typeof health.boot_enabled !== 'boolean' || null,
						change: ev => this.start(serviceAction, [ev.target.checked ? 'enable' : 'disable'],
							'Updating start on boot…') }),
					'Start on boot' + (this.health && typeof health.boot_enabled !== 'boolean' ? ' (unavailable)' : '')
				])
			])
		]);

		const results = new Map(this.tests.map(result => [result.name, result]));
		const head = ['Use', 'Resolver', 'Last test', 'Actions'];
		const table = element('table', { class: 'dcp-table' }, [
			element('thead', {}, [element('tr', {}, head.map(label => element('th', { scope: 'col' }, [label])))]),
			element('tbody', {}, this.rows.map((row, index) => {
				const parsed = !row.source && decoded(row.stamp);
				const protocol = row.source ? 'Subscription' : parsed ? parsed.details.Protocol : 'Static';
				const host = parsed && (parsed.details.Host || parsed.details.Address);
				const result = results.get(row.name);
				const stampMatches = result && sameResolver(result, row);
				const lastTest = stampMatches ? [
					element('span', { class: 'dcp-result ' + (result.ok ? 'dcp-pass' : 'dcp-fail') }, [result.ok ? 'Passed' : 'Failed']),
					Number.isInteger(result.initial_rtt_ms) || result.transport ? element('small', {}, [
						[Number.isInteger(result.initial_rtt_ms) ? 'Initial RTT · ' + result.initial_rtt_ms + ' ms' : null,
							result.transport].filter(Boolean).join(' · ')
					]) : null,
					element('small', {}, [new Date(result.time * 1000).toLocaleString()]),
					!result.ok ? element('small', { class: 'dcp-test-error' }, [result.message]) : null
				] : [element('small', {}, ['Not tested'])];
				const box = element('input', { type: 'checkbox', 'aria-label': 'Enable ' + row.name,
					'data-dcp-focus': 'enable-' + index,
					checked: row.enabled || null, disabled: blocked || null,
					change: ev => { row.enabled = ev.target.checked; this.draw(); } });
				const actions = [
					button('Test', () => this.start(test, [row], 'Testing ' + row.name + '…'), { disabled: blocked }),
					!row.source ? button('Edit', () => this.edit(row), { disabled: blocked }) : null
				];
				return element('tr', {}, [
					element('td', { class: 'dcp-check-cell' }, [box]),
					element('td', { class: 'dcp-resolver' }, [element('strong', {}, [row.name]),
						element('small', {}, [protocol + (host && host !== row.name ? ' · ' + host : '')])]),
					element('td', { class: 'dcp-result-cell' }, lastTest),
					element('td', { class: 'dcp-action-cell' }, [element('div', { class: 'dcp-toolbar' }, actions)])
				]);
			}))
		]);

		const panel = element('section', { class: 'dcp-panel' }, [
			element('div', { class: 'dcp-panel-heading' }, [
				element('div', {}, [element('h3', {}, ['Resolvers']),
					element('p', {}, [selected.length + ' selected · ' + this.rows.length + ' total'])]),
				element('div', { class: 'dcp-toolbar' }, [
					button('Test all', () => this.start(testAll, [this.rows], 'Starting resolver tests…'),
						{ disabled: blocked || !this.rows.length }),
					button('Add resolver', () => this.edit(null), { style: 'primary', disabled: blocked })
				])
			]),
			this.rows.length ? table : element('p', { class: 'dcp-empty' }, ['Add a DoH URL or a DNS stamp to get started.'])
		]);
		this.draftNotice = element('span', { class: 'dcp-draft', 'aria-live': 'polite' });
		this.reloadButton = button('Refresh', () => this.reload(), { disabled: this.busy });
		this.applyButton = button('Save & Apply', () =>
			this.start(apply, [this.revision, this.rows, this.draftSettings()], 'Applying configuration and checking DNS…'),
			{ style: 'primary' });
		const footer = element('div', { class: 'dcp-footer' }, [
			this.draftNotice, element('div', { class: 'dcp-toolbar' }, [this.reloadButton, this.applyButton])
		]);
		this.notice.hidden = !this.message;
		this.notice.className = 'dcp-notice dcp-notice-' + this.outcome;
		this.notice.textContent = this.message || '';
		dom.content(this.root, [header, this.notice, panel, this.connectionSettings(blocked), footer]);
		this.updateActions();
		if (focusKey) {
			const control = this.root.querySelector('[data-dcp-focus="' + focusKey + '"]');
			if (control) control.focus({ preventScroll: true });
		}
	},

	connectionSettings: function(blocked) {
		const listen = element('input', { type: 'text', spellcheck: 'false', placeholder: '127.0.0.1:5353, [::1]:5353',
			value: this.listenText, disabled: blocked || null, 'data-dcp-focus': 'listen',
			'aria-describedby': 'dcp-listen-help', input: ev => {
				this.listenText = ev.target.value;
				this.updateActions();
			} });
		const strategy = element('select', { disabled: blocked || null, 'data-dcp-focus': 'strategy', change: ev => {
			this.strategy = ev.target.value;
			this.draw();
		} }, [...Object.keys(strategies), ...(!Object.hasOwn(strategies, this.strategy) ? [this.strategy] : [])]
			.map(value => element('option', { value, selected: value === this.strategy || null }, [value])));
		const count = element('input', { type: 'number', min: 1, max: 2147483647, value: this.strategyCount,
			disabled: blocked || null, input: ev => { this.strategyCount = ev.target.value; this.updateActions(); } });
		const bootstrap = element('input', { type: 'text', spellcheck: 'false', placeholder: packageBootstrap,
			value: this.bootstrapText, disabled: blocked || null, 'data-dcp-focus': 'bootstrap',
			'aria-describedby': 'dcp-bootstrap-help' });
		const updateBootstrap = () => {
			this.bootstrapText = bootstrap.value;
			defaults.disabled = blocked || this.bootstrapText === packageBootstrap;
			this.updateActions();
		};
		const defaults = button('Use package defaults', () => {
			bootstrap.value = packageBootstrap;
			updateBootstrap();
			bootstrap.focus();
		}, { disabled: blocked || this.bootstrapText === packageBootstrap });
		bootstrap.addEventListener('input', updateBootstrap);
		const http3 = element('input', { type: 'checkbox', checked: this.http3 || null, disabled: blocked || null,
			change: ev => { this.http3 = ev.target.checked; this.updateActions(); } });
		return element('section', { class: 'dcp-panel dcp-settings', 'aria-labelledby': 'dcp-settings-heading' }, [
			element('h3', { id: 'dcp-settings-heading' }, ['Connection settings']),
			element('div', { class: 'dcp-field' }, [
				field('DNS listen addresses', listen),
				element('small', { id: 'dcp-listen-help' }, [
					'Separate addresses with commas or spaces and include a port for each. ' +
					'If dnsmasq forwards to this proxy, add the new listener first, update the dnsmasq forwarder, ' +
					'then remove the old listener.'
				])
			]),
			element('div', { class: 'dcp-strategy' }, [
				field('Load-balancing strategy', strategy, strategies[this.strategy] ||
					'Value from the configuration. Choose a listed strategy to change it.'),
				this.strategy === 'p<n>' ? field('Resolver count', count) : null
			]),
			element('div', { class: 'dcp-bootstrap dcp-field' }, [
				element('div', { class: 'dcp-bootstrap-input' }, [
					field('Bootstrap DNS servers', bootstrap), defaults
				]),
				element('small', { id: 'dcp-bootstrap-help' }, [
					'Separate IP addresses with spaces or commas. ' +
					(this.bootstrapFirst ? 'At startup, these servers are tried before the router’s system DNS. ' :
						'At startup, these servers are tried if the router’s system DNS fails. ') +
					(this.legacyBootstrap ? 'An empty list falls back to previously configured bootstrap servers.' :
						'Leave empty to use system DNS at startup.')
				])
			]),
			element('label', { class: 'dcp-toggle' }, [http3, 'Enable HTTP/3 for DoH']),
			element('small', {}, ['Resolver tests use the applied connection settings.'])
		]);
	},

	reload: async function() {
		if (this.hasChanges() && !window.confirm('Discard unsaved changes?')) return;
		try {
			const state = await read();
			this.install(state);
			this.message = state.job.message || '';
			this.outcome = state.job.ok === false ? 'error' : 'success';
			this.draw();
			this.refreshHealth();
			if (state.job.running) this.watch(state.job);
		} catch (error) { this.showError(error); }
	},

	confirmStop: function() {
		const cancel = button('Cancel', ui.hideModal);
		ui.showModal('Stop DNSCrypt Proxy?', [element('div', { class: 'dcp-modal' }, [
			element('p', {}, ['If dnsmasq forwards all external DNS queries to DNSCrypt Proxy, clients may lose access to external DNS until the service starts again.']),
			element('div', { class: 'right dcp-toolbar' }, [
				cancel,
				button('Stop service', () => {
					ui.hideModal();
					this.start(serviceAction, ['stop'], 'Stopping DNSCrypt Proxy…');
				}, { style: 'danger' })
			])
		])]);
		cancel.focus();
	},

	restorePreview: function() {
		if (!this.backup) return;
		const backup = this.backup;
		const previous = backup.settings, current = this.appliedSettings;
		const changes = [
			['DNS listen addresses', current.listen_addresses.join(', ') || 'None', previous.listen_addresses.join(', ') || 'None'],
			['Load-balancing strategy', current.lb_strategy, previous.lb_strategy],
			['Bootstrap DNS servers', formatBootstrap(current.bootstrap_resolvers), formatBootstrap(previous.bootstrap_resolvers)],
			['HTTP/3 for DoH', current.http3 ? 'On' : 'Off', previous.http3 ? 'On' : 'Off']
		].filter(([, current, previous]) => current !== previous);
		ui.showModal('Restore previous configuration', [element('div', { class: 'dcp-modal' }, [
			element('p', {}, ['This restores the previous dnscrypt-proxy configuration and checks that DNS works.']),
			element('dl', { class: 'dcp-stamp-details dcp-preview' }, [
				element('dt', {}, ['Current selection']), element('dd', {}, [formatSelection(this.enabled)]),
				element('dt', {}, ['Backup selection']), element('dd', {}, [formatSelection(backup.enabled)]),
				...changes.flatMap(([label, before, after]) => [
					element('dt', {}, [label]), element('dd', {}, [before + ' → ' + after])
				])
			]),
			this.hasChanges() ?
				element('p', {}, ['A successful restore discards unsaved changes.']) : null,
			element('div', { class: 'right dcp-toolbar' }, [
				button('Cancel', ui.hideModal),
				button('Restore & Apply', () => {
					ui.hideModal();
					this.start(restore, [this.revision, backup.revision], 'Restoring configuration and checking DNS…');
				}, { style: 'primary' })
			])
		])]);
	},

	diagnostics: function() {
		const domain = element('input', { type: 'text', maxlength: 254, spellcheck: 'false', value: 'example.com' });
		const type = element('select', { 'aria-label': 'Record type' },
			['A', 'AAAA'].map(value => element('option', { value }, [value])));
		const result = element('div', { class: 'dcp-diagnostic-result', role: 'status' });
		const logs = element('pre', { class: 'dcp-logs' });
		const lookup = async ev => {
			ev.preventDefault();
			if (submit.disabled) return;
			submit.disabled = true;
			result.textContent = 'Querying local DNS…';
			try {
				const reply = await diagnose(domain.value.trim(), type.value);
				const describe = item => item.code + ' · ' + (item.answers.join(', ') || 'No address records');
				dom.content(result, [
					element('p', {}, [reply.domain + ' · ' + reply.type + ' · ' +
						(reply.listeners.length ? 'DNSCrypt Proxy' : reply.code)]),
					...reply.listeners.map(listener =>
						element('p', {}, [listener.address + ' · ' + describe(listener)])),
					element('p', {}, ['Router DNS (127.0.0.1:53) · ' + describe(reply.dnsmasq)]),
					reply.dnsmasq.forwarders.length ? element('p', {}, ['Configured dnsmasq forwarders · ' +
						reply.dnsmasq.forwarders.join(', ')]) : null
				].filter(Boolean));
				logs.textContent = reply.logs.length ? reply.logs.join('\n') : 'No recent messages in the system log.';
			} catch (error) { result.textContent = error.message; }
			finally { submit.disabled = false; }
		};
		const submit = element('button', { type: 'submit', class: buttonClass('primary') }, ['Run lookup']);
		ui.showModal('DNS diagnostics', [element('div', { class: 'dcp-modal' }, [
			element('form', { submit: lookup }, [
				element('div', { class: 'dcp-lookup' }, [field('Domain', domain), field('Record type', type), submit]),
				result
			]),
			element('h4', {}, ['Recent service messages']), logs,
			element('div', { class: 'right dcp-toolbar' }, [button('Close', ui.hideModal)])
		])]);
		domain.focus();
		lookup({ preventDefault: () => {} });
	},

	remove: function(row) {
		ui.showModal('Delete resolver', [element('div', { class: 'dcp-modal' }, [
			element('p', {}, ['Remove ' + row.name + ' the next time you apply changes?']),
			element('div', { class: 'right dcp-toolbar' }, [button('Cancel', () => this.edit(row)),
				button('Delete resolver', () => {
					this.rows.splice(this.rows.indexOf(row), 1);
					ui.hideModal();
					this.draw();
				}, { style: 'danger' })])
		])]);
	},

	edit: function(row) {
		const url = element('input', { type: 'text', inputmode: 'url', spellcheck: 'false', placeholder: 'https://dns.example.org/dns-query' });
		const ip = element('input', { type: 'text', spellcheck: 'false', placeholder: '192.0.2.10 or 2001:db8::10' });
		const imported = element('textarea', { rows: 2, spellcheck: 'false', placeholder: 'sdns://…' });
		const name = element('input', { type: 'text', maxlength: 253, spellcheck: 'false' });
		const output = element('textarea', { rows: 2, readonly: 'readonly', spellcheck: 'false' });
		const error = element('p', { role: 'status', class: 'dcp-form-status' });
		const details = element('dl', { class: 'dcp-stamp-details' });
		const initial = row && decoded(row.stamp);
		let mode = row ? 'stamp' : 'url', parsed, suggested = '';
		if (row) {
			name.value = row.name;
			imported.value = row.stamp;
			if (initial && initial.endpoint) {
				url.value = initial.endpoint;
				ip.value = initial.address;
				try { if (stamps.fromUrl(url.value, ip.value).stamp === row.stamp) mode = 'url'; } catch (_) {}
			}
		}
		const urlFields = element('div', { class: 'dcp-editor-fields' }, [field('DoH URL', url),
			field('Server IP (optional)', ip, 'Use this IP to connect and keep the URL hostname for TLS.')]);
		const stampFields = element('div', {}, [field('Paste an existing DNS stamp', imported)]);
		const copy = button('Copy stamp', async () => {
			try {
				if (!navigator.clipboard) throw new Error();
				await navigator.clipboard.writeText(output.value);
				error.textContent = 'Stamp copied.';
			} catch (_) {
				output.focus();
				output.select();
				let copied = false;
				try { copied = document.execCommand('copy'); } catch (_) {}
				error.textContent = copied ? 'Stamp copied.' : 'Stamp selected. Use your copy shortcut.';
			}
		});
		const save = button(row ? 'Update' : 'Add', () => {
			update();
			if (save.disabled) return;
			const entry = { name: name.value.trim(), stamp: parsed.stamp, source: false, enabled: row ? row.enabled : false };
			if (row) Object.assign(row, entry);
			else this.rows.push(entry);
			ui.hideModal();
			this.draw();
		}, { style: 'primary' });

		const pickMode = value => {
			mode = value;
			update();
			(mode === 'url' ? url : imported).focus();
		};
		const urlMode = button('DoH URL', () => pickMode('url'));
		const stampMode = button('DNS stamp', () => pickMode('stamp'));
		const update = () => {
			let reason = '', fieldError = false;
			parsed = null;
			urlFields.hidden = mode !== 'url';
			stampFields.hidden = mode !== 'stamp';
			urlMode.setAttribute('aria-pressed', String(mode === 'url'));
			stampMode.setAttribute('aria-pressed', String(mode === 'stamp'));
			urlMode.className = buttonClass(mode === 'url' ? 'primary' : undefined);
			stampMode.className = buttonClass(mode === 'stamp' ? 'primary' : undefined);
			const input = mode === 'url' ? url : imported;
			try {
				if (input.value.trim()) parsed = mode === 'url' ? stamps.fromUrl(url.value, ip.value) :
					stamps.decode(imported.value.trim());
			} catch (e) { reason = e.message; fieldError = true; }
			if (parsed && (!name.value || name.value === suggested)) name.value = parsed.name;
			if (parsed) suggested = parsed.name;
			const label = name.value.trim();
			if (parsed && (!label || new TextEncoder().encode(label).length > 253 || /[\u0000-\u001f\u007f]/.test(label)))
				reason = 'Enter a valid resolver name.';
			if (parsed && this.rows.some(r => r !== row && r.name === label)) reason = 'This resolver name is already in use.';
			input.setAttribute('aria-invalid', String(fieldError));
			name.setAttribute('aria-invalid', String(!!parsed && !!reason));
			output.value = parsed ? parsed.stamp : '';
			dom.content(details, parsed ? Object.entries(parsed.details).flatMap(([key, value]) =>
				[element('dt', {}, [key]), element('dd', {}, [value])]) : []);
			error.textContent = reason;
			save.disabled = !!reason || !parsed;
			copy.disabled = !parsed;
		};
		for (const input of [url, ip, imported, name]) input.addEventListener('input', update);
		update();
		ui.showModal(row ? 'Edit resolver' : 'Add resolver', [element('div', { class: 'dcp-modal' }, [
			element('div', { class: 'dcp-modes', role: 'group', 'aria-label': 'Resolver input type' }, [urlMode, stampMode]),
			urlFields, stampFields, field('Name', name),
			element('div', { class: 'dcp-preview' }, [
				field('DNS stamp preview', output), details,
				element('div', { class: 'dcp-toolbar' }, [copy])
			]),
			error,
			element('div', { class: 'dcp-modal-footer' }, [
				row ? button('Delete…', () => this.remove(row), { style: 'danger' }) : element('span'),
				element('div', { class: 'right dcp-toolbar' }, [button('Cancel', ui.hideModal), save])
			])
		])]);
		(mode === 'url' ? url : imported).focus();
	},

	showError: function(error) {
		this.message = error.message;
		this.outcome = 'error';
		this.draw();
	},

	start: async function(call, args, label) {
		if (this.busy) return;
		this.busy = true;
		this.outcome = 'working';
		this.message = label;
		this.draw();
		try { await this.watch(await call(...args)); }
		catch (error) { this.busy = false; this.showError(error); }
	},

	watch: async function(job) {
		this.busy = true;
		this.outcome = 'working';
		this.draw();
		try {
			let result = job, completed = 0;
			while (result.running) {
				await new Promise(resolve => setTimeout(resolve, 700));
				result = await status();
				if (result.id !== job.id) throw new Error('Another operation has started. Refresh for the latest result.');
				if (result.completed && result.completed !== completed) {
					completed = result.completed;
					this.tests = (await read()).tests;
				}
				if (result.message) this.message = result.message;
				this.draw();
			}
			this.message = result.message;
			this.outcome = result.ok ? 'success' : 'error';
			if (job.method === 'service_action') {
				await this.refreshHealth();
			} else {
				const state = await read();
				if (job.method === 'apply' || job.method === 'restore') {
					if (result.ok) this.install(state);
					else this.backup = state.backup;
					await this.refreshHealth();
				} else {
					this.tests = state.tests;
				}
			}
		} catch (error) { this.showError(error); }
		finally { this.busy = false; this.draw(); }
	}
});
