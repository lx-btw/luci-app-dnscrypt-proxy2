'use strict';
'require baseclass';

function check(ok, message) {
	if (!ok) throw new Error(message);
}

function encoded(bytes) {
	return btoa(String.fromCharCode.apply(null, bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function hex(bytes) {
	return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

function validAddress(address) {
	if (!address) return;
	const m = /^(\[[0-9a-f:.]+\]|[0-9.]+)(?::([0-9]+))?$/i.exec(address);
	check(m && (!m[2] || (+m[2] > 0 && +m[2] <= 65535)), 'Invalid server IP address or port.');
	try {
		check(new URL('https://' + address).hostname.toLowerCase() === m[1].toLowerCase() || m[1][0] === '[', 'Invalid IP.');
	} catch (_) { throw new Error('Invalid server IP address.'); }
}

function decode(stamp) {
	const raw = stamp.slice(7);
	check(stamp.startsWith('sdns://') && /^[A-Za-z0-9_-]+$/.test(raw) && raw.length <= 8185, 'Invalid DNS stamp.');
	let bytes;
	try { bytes = Uint8Array.from(atob(raw.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); }
	catch (_) { throw new Error('Invalid stamp encoding.'); }
	check(encoded(bytes) === raw && bytes.length > 9, 'Invalid stamp encoding.');
	const proto = bytes[0];
	check(proto === 1 || proto === 2, 'Use a DNSCrypt or DoH resolver stamp.');
	let pos = 9;
	const decoder = new TextDecoder('utf-8', { fatal: true });
	function field(list) {
		check(pos < bytes.length, 'Truncated stamp.');
		const tag = bytes[pos++], length = list ? tag & 127 : tag;
		check(pos + length <= bytes.length, 'Truncated stamp field.');
		const value = bytes.slice(pos, pos + length);
		pos += length;
		return { value, more: list && (tag & 128) };
	}
	function stringField() { return decoder.decode(field(false).value); }
	const address = stringField();
	validAddress(address);
	const properties = ['DNSSEC', 'No logs', 'No filter'].filter((_, i) => bytes[1] & (1 << i));
	let name, details, endpoint;
	if (proto === 2) {
		const hashes = [];
		let chunk;
		do {
			chunk = field(true);
			check(chunk.value.length === 32 || (!chunk.value.length && !chunk.more && !hashes.length), 'Invalid certificate hash.');
			if (chunk.value.length) hashes.push(hex(chunk.value));
		} while (chunk.more);
		const host = stringField(), path = stringField();
		check(host && !/[\s/?#@\\]/.test(host) && path.startsWith('/') && !/[\u0000-\u001f]/.test(path), 'Invalid DoH endpoint.');
		const url = new URL('https://' + host);
		name = url.hostname;
		url.pathname = path.replace(/%/g, '%25').replace(/\\/g, '%5C');
		endpoint = url.href;
		details = { Protocol: 'DoH', Host: host, Path: path };
		if (hashes.length) details['Certificate hashes'] = hashes.join(', ');
	} else {
		const key = field(false).value;
		name = stringField();
		check(address && key.length === 32 && name, 'Invalid DNSCrypt address, key or provider.');
		details = { Protocol: 'DNSCrypt', Provider: name, 'Public key': hex(key) };
	}
	check(pos === bytes.length, 'This stamp contains extra fields unsupported by dnscrypt-proxy 2.1.5.');
	if (address) details.Address = address;
	if (properties.length) details['Declared properties'] = properties.join(', ');
	return { name, stamp, details, endpoint, address };
}

function fromUrl(input, serverIp) {
	input = input.trim();
	check(/^https:\/\//i.test(input), 'Enter an HTTPS DoH URL.');
	let url;
	try { url = new URL(input); } catch (_) { throw new Error('Invalid DoH URL.'); }
	check(!url.username && !url.password && !/[?#]/.test(input), 'Use a DoH URL without credentials, query parameters or a fragment.');
	check(!/%2f/i.test(url.pathname), 'Encoded path separators are unsupported by dnscrypt-proxy 2.1.5.');
	let path;
	try { path = decodeURIComponent(url.pathname); } catch (_) { throw new Error('Invalid URL path encoding.'); }
	let address = (serverIp || '').trim();
	if (address) {
		if (address.includes(':') && !address.startsWith('[')) address = '[' + address + ']';
		check(/^(\[[0-9a-f:.]+\]|[0-9.]+)$/i.test(address), 'Enter an IPv4 or IPv6 address without a port.');
		validAddress(address);
	}
	const data = [2, 0,0,0,0,0,0,0,0];
	for (const value of [address, '', url.host, path]) {
		const bytes = new TextEncoder().encode(value);
		check(bytes.length <= 255, 'The hostname and path must each fit in 255 UTF-8 bytes.');
		data.push(bytes.length, ...bytes);
	}
	return decode('sdns://' + encoded(data));
}

function parse(input) {
	input = input.trim();
	return input.startsWith('sdns://') ? decode(input) : fromUrl(input);
}

return baseclass.extend({ parse, decode, fromUrl });
