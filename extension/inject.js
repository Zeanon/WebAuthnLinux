/*
 * WebAuthnLinux Injector Script
 *
 * Original: Grammatopoulos Athanasios Vasileios (GramThanos)
 * Modifications by Samveen
 */
(function () {
	'use strict';

	// In a frame embedded by another origin the browser's own WebAuthn has to
	// enforce the permission rules, so stay out of the way completely
	for (let w = window; w !== w.parent; w = w.parent) {
		try {
			if (w.parent.location.origin !== window.location.origin) return;
		} catch (e) {
			return;
		}
	}

	// Without a `browser` namespace, that name can resolve to a page element with this id
	const Browser = globalThis.browser?.runtime?.id ? globalThis.browser : globalThis.chrome;
	let config = null;
	let configWanted = false;
	// Requests of this page that have no answer yet
	const pending = new Set();

	// Tell webauthn-linux.js, which runs in the page itself, what the user has set
	const sendConfig = () => {
		if (config && configWanted) window.postMessage({ source: 'webauthn-linux-config', ...config }, window.location.origin);
	};

	const relay = (message) => {
		try {
			const sending = Browser.runtime.sendMessage(message);
			if (sending && typeof sending.catch === "function") {
				sending.catch(e => {
					console.error("WebAuthnLinux: Failed to contact background", e);
				});
			}
		} catch (e) {
			console.error("WebAuthnLinux: Failed to contact background", e);
		}
	};

	// Relay messages from the page script to the background
	window.addEventListener('message', function (event) {
		if (event.source !== window || !event.data) return;

		if (event.data.source === 'webauthn-linux-config-request') {
			configWanted = true;
			sendConfig();
		} else if (event.data.source === 'webauthn-linux-injected'
			&& (event.data.action === 'trigger_authenticator' || event.data.action === 'abort_authenticator')) {
			if (event.data.action === 'trigger_authenticator') pending.add(event.data.id);
			else pending.delete(event.data.id);
			relay(event.data);
		}
	});

	// A page that is left cannot receive an answer any more
	window.addEventListener('pagehide', () => {
		if (pending.size) relay({ action: 'abort_authenticator' });
	});

	// ... but it may come back from the back/forward cache, still waiting
	window.addEventListener('pageshow', (event) => {
		if (!event.persisted) return;
		for (const id of pending) {
			window.postMessage({
				source: 'webauthn-linux-content-script',
				id, status: 'error', errorName: 'NotAllowedError', error: 'The page was left'
			}, window.location.origin);
		}
		pending.clear();
	});

	// Listen for messages from background (authenticator response) and forward to page
	try {
		Browser.runtime.onMessage.addListener((message) => {
			if (message.extensionResponse) {
				pending.delete(message.id);
				window.postMessage({
					source: 'webauthn-linux-content-script',
					...message
				}, window.location.origin);
			}
		});
	} catch (e) { console.error("WebAuthnLinux: Error in listener", e); }

	Browser.storage.local.get(['option@development', 'option@debugLogging']).then((items) => {
		const enabled = (name) => Boolean(items[name] ?? OPTION_DEFAULTS[name]);
		config = { enabled: enabled('option@development'), debugLogging: enabled('option@debugLogging') };
		sendConfig();
	}).catch(e => {
		console.error("WebAuthnLinux: Failed to read options", e);
	});

}());
