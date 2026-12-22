/*
 * WebAuthnLinux
 * Script: WebAuthn Linux Credential Provider
 *
 * Original: Grammatopoulos Athanasios Vasileios (GramThanos)
 * Modifications by Samveen
 */

window.WebAuthnLinux = window.WebAuthnLinux || ((cWindow, credentials, PKCredential) => {
	let WebAuthnLinux = {

		// Initialize
		init: function () {
			// Production defaults
			this._debugLogging = false;

			// Store WebAuthn references
			this.WebAuthn = {
				'scope': credentials,
				'create': credentials.create,
				'get': credentials.get,
			};
			this.PKCredential = {
				'scope': PKCredential,
				'isUserVerifyingPlatformAuthenticatorAvailable': PKCredential.isUserVerifyingPlatformAuthenticatorAvailable
			};

			// Override functions
			let self = this;
			credentials.create = function () { return self.create.apply(self, arguments); };
			credentials.get = function () { return self.get.apply(self, arguments); };

			PKCredential.isUserVerifyingPlatformAuthenticatorAvailable = function () {
				return self.isUserVerifyingPlatformAuthenticatorAvailable.apply(self, arguments);
			}
		},

		// Ask the content script what the user has set. Only done once WebAuthn is
		// used, so that other pages see no messages of the extension
		isEnabled: function () {
			this.enabled ??= new Promise(resolve => {
				cWindow.addEventListener('message', (event) => {
					if (event.source !== cWindow || event.data?.source !== 'webauthn-linux-config') return;
					this._debugLogging = event.data.debugLogging;
					resolve(event.data.enabled);
				});
				cWindow.setTimeout(() => resolve(false), 5000);
				cWindow.postMessage({ source: 'webauthn-linux-config-request' }, cWindow.location.origin);
			});
			return this.enabled;
		},

		handleResponse: function (data) {
			// Find instance
			let instance = false;
			for (var i = this.instances.length - 1; i >= 0; i--) {
				if (this.instances[i].id == data.id) {
					instance = this.instances[i];
				}
			}
			if (!instance) return;

			// Do action
			if (instance.status == 'unassigned') {
				instance.status = 'assigned';
			}

			if (instance.status == 'assigned') {
				// Only proceed if we have a credential or an explicit error/completion
				if (!data.credential && data.status !== 'completed' && data.status !== 'error') {
					return;
				}

				instance.status = 'completed';

				if (this._debugLogging) console.log("WebAuthnLinux: Response received", data);

				// The user wants a security key or phone, or we have no credential for this site
				if (data.fallback) {
					this.useBrowser(instance);
					return;
				}

				let obj = data.credential ? this.unserialize(data.credential) : null;
				if (obj) {
					this.processValidCredential(obj, instance);
				} else if (data.status === 'error') {
					instance.reject(data.errorName ?
						new DOMException(data.error, data.errorName) :
						new Error(data.error || 'Identity verification failed'));
				} else {
					instance.reject(new Error('Process cancelled or empty response.'));
				}
				return;
			}
		},

		// Hand the unchanged request to the browser's own WebAuthn implementation
		useBrowser: function (instance) {
			// The browser needs the page to have focus again after our window closed
			const focused = document.hasFocus() ? Promise.resolve() : new Promise(done => {
				cWindow.addEventListener('focus', done, { once: true });
				cWindow.setTimeout(done, 1000);
			});
			focused
				.then(() => this.WebAuthn[instance.authn].call(this.WebAuthn.scope, instance.options))
				.then(instance.resolve, instance.reject);
		},

		// Helper to construct the native memory prototype structures cleanly
		processValidCredential: function(obj, instance) {
			if (typeof obj === 'string') obj = this.unserialize(obj);

			const toBuffer = (target) => {
				if (target && target.constructor === "ArrayBuffer" && Array.isArray(target.data)) {
					return new Uint8Array(target.data).buffer;
				}
				return target;
			};

			const trueRawId = toBuffer(obj.rawId);
			const trueClientData = toBuffer(obj.response?.clientDataJSON);
			const trueAttestation = toBuffer(obj.response?.attestationObject);
			const trueSignature = toBuffer(obj.response?.signature);
			const trueUserHandle = toBuffer(obj.response?.userHandle);
			const trueAuthData = toBuffer(obj.response?.authenticatorData);

			const isAssertion = (trueSignature !== undefined || obj.response?.signature !== undefined);
			const nativeMockCred = Object.create(PublicKeyCredential.prototype);
			const nativeMockResp = Object.create(isAssertion ? AuthenticatorAssertionResponse.prototype : AuthenticatorAttestationResponse.prototype);
			const extensionResults = obj.getClientExtensionResults || {};
			const publicKey = toBuffer(obj.response?.publicKey) || null;
			const algorithm = obj.response?.publicKeyAlgorithm;

			const base64url = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
				.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

			let responseProperties = {
				clientDataJSON: { value: trueClientData, enumerable: true }
			};

			if (isAssertion) {
				responseProperties.signature = { value: trueSignature, enumerable: true };
				responseProperties.userHandle = { value: trueUserHandle, enumerable: true };
				responseProperties.authenticatorData = { value: trueAuthData, enumerable: true };
			} else {
				responseProperties.attestationObject = { value: trueAttestation, enumerable: true };
				responseProperties.getTransports = { value: () => ['internal'], enumerable: true };
				responseProperties.getAuthenticatorData = { value: () => trueAuthData, enumerable: true };
				responseProperties.getPublicKey = { value: () => publicKey, enumerable: true };
				responseProperties.getPublicKeyAlgorithm = { value: () => algorithm, enumerable: true };
			}

			Object.defineProperties(nativeMockResp, responseProperties);

			// The native toJSON() inherited from the prototype rejects objects it did not create
			const toJSON = () => {
				const response = { clientDataJSON: base64url(trueClientData) };
				if (isAssertion) {
					response.authenticatorData = base64url(trueAuthData);
					response.signature = base64url(trueSignature);
					if (trueUserHandle) response.userHandle = base64url(trueUserHandle);
				} else {
					response.attestationObject = base64url(trueAttestation);
					response.authenticatorData = base64url(trueAuthData);
					response.transports = ['internal'];
					response.publicKeyAlgorithm = algorithm;
					if (publicKey) response.publicKey = base64url(publicKey);
				}
				return {
					id: obj.id,
					rawId: base64url(trueRawId),
					type: 'public-key',
					authenticatorAttachment: 'platform',
					clientExtensionResults: extensionResults,
					response
				};
			};

			Object.defineProperties(nativeMockCred, {
				id: { value: obj.id, enumerable: true },
				rawId: { value: trueRawId, enumerable: true },
				response: { value: nativeMockResp, enumerable: true },
				type: { value: 'public-key', enumerable: true },
				authenticatorAttachment: { value: 'platform', enumerable: true },
				getClientExtensionResults: { value: () => extensionResults, enumerable: true },
				toJSON: { value: toJSON }
			});

			instance.resolve(nativeMockCred);
		},

		connect: function (instance, send = true) {
			if (!send) return;

			// Prepare the payload
			const payload = {
				id: instance.id,
				type: instance.type,
				url: instance.url,
				options: this.serialize(instance.options),
				credential: this.serialize(instance.credential),
				extensions: this.serialize(instance.extensions),

				// Signal for inject.js relay
				source: 'webauthn-linux-injected',
				action: 'trigger_authenticator',
				data: {
					id: instance.id,
					type: instance.type,
					url: instance.url,
					options: this.serialize(instance.options),
					authn: instance.authn // 'create' or 'get'
				}
			};

			// Send to content script
			window.postMessage(payload, window.location.origin);

			// Setup listener for response
			const responseHandler = (event) => {
				if (event.source !== window || !event.data) return;

				// Check if it's the response for this ID from our content script
				if (event.data.id === instance.id && event.data.source === 'webauthn-linux-content-script') {
					window.removeEventListener('message', responseHandler);
					this.handleResponse(event.data);
				}
			};
			window.addEventListener('message', responseHandler);

			const cancel = (reason) => {
				if (instance.status === 'completed') return;
				instance.status = 'completed';
				window.removeEventListener('message', responseHandler);
				window.postMessage({ source: 'webauthn-linux-injected', action: 'abort_authenticator', id: instance.id }, window.location.origin);
				instance.reject(reason);
			};

			const signal = instance.options.signal;
			if (signal) signal.addEventListener('abort', () => cancel(signal.reason), { once: true });

			const timeout = instance.options.publicKey.timeout;
			if (timeout > 0) {
				// Leave at least enough time for a fingerprint
				cWindow.setTimeout(() => cancel(new DOMException('The request timed out', 'NotAllowedError')), Math.max(timeout, 15000));
			}
		},

		instances: [],

		// The browser takes any iterable as a list, but some can only be read once.
		// So read them here and use the arrays everywhere, without changing the site's objects.
		withArrays: function (options) {
			const publicKey = options?.publicKey;
			if (!publicKey) return options;

			const toArray = value => !Array.isArray(value) && typeof value === 'object'
				&& typeof value?.[Symbol.iterator] === 'function' ? Array.from(value) : value;
			const override = (object, changes) => Object.create(object, Object.fromEntries(
				Object.entries(changes).map(([name, value]) => [name, { value, enumerable: true }])));

			const changes = {};
			for (const name of ['pubKeyCredParams', 'allowCredentials', 'excludeCredentials', 'hints', 'attestationFormats']) {
				const original = publicKey[name];
				const list = toArray(original);
				if (!Array.isArray(list)) continue;
				const items = Array.from(list, item => {
					const transports = toArray(item?.transports);
					return transports === item?.transports ? item : override(item, { transports });
				});
				if (list !== original || items.some((item, i) => item !== list[i])) changes[name] = items;
			}
			return Object.keys(changes).length
				? override(options, { publicKey: override(publicKey, changes) })
				: options;
		},

		// Substitute WebAuthn functions
		create: function (options) {
			try {
				options = this.withArrays(options);
			} catch (e) {
				// Like the browser, reject instead of throwing at the caller
				return Promise.reject(e);
			}
			if (!options?.publicKey
				// The site adds a passkey silently after a password login: no window for that
				|| options.mediation === 'conditional'
				// The site asks for a security key or phone, which only the browser can reach
				|| options.publicKey.authenticatorSelection?.authenticatorAttachment === 'cross-platform') {
				return this.WebAuthn.create.call(this.WebAuthn.scope, options);
			}
			return this.takeOver('create', options);
		},
		get: function (options) {
			try {
				options = this.withArrays(options);
			} catch (e) {
				// Like the browser, reject instead of throwing at the caller
				return Promise.reject(e);
			}
			// Passkey autofill belongs to the browser, which also handles aborting it
			if (!options?.publicKey || options.mediation === 'conditional' || this.onlySecurityKeys(options.publicKey)) {
				return this.WebAuthn.get.call(this.WebAuthn.scope, options);
			}
			return this.takeOver('get', options);
		},

		// The site only knows security keys for this account, which we are not
		onlySecurityKeys: function (publicKey) {
			const allowed = publicKey.allowCredentials;
			return Boolean(allowed?.length) && Array.from(allowed).every(credential =>
				credential.transports?.length && credential.transports.every(t => ['usb', 'nfc', 'ble'].includes(t)));
		},

		takeOver: async function (authn, options) {
			if (!await this.isEnabled()) {
				return this.WebAuthn[authn].call(this.WebAuthn.scope, options);
			}
			if (options.signal?.aborted) throw options.signal.reason;

			return new Promise((resolve, reject) => {
				let instance = {
					status: 'unassigned',
					type: 'biometric',
					authn,
					url: cWindow.location.href,
					// Unique across reloads, so a late reply cannot hit a new request
					id: cWindow.crypto.randomUUID(),
					resolve: resolve,
					reject: reject,
					options,
					credential: null
				};
				this.instances.push(instance);
				this.connect(instance);
			});
		},

		isUserVerifyingPlatformAuthenticatorAvailable: async function () {
			if (await this.isEnabled()) return true;
			return this.PKCredential.isUserVerifyingPlatformAuthenticatorAvailable.call(this.PKCredential.scope);
		},

		serialize: function (obj) {
			let parseObject = function (value) {
				// Any kind of buffer becomes its bytes, also a DataView or one from another frame
				const isView = ArrayBuffer.isView(value);
				if (isView || Object.prototype.toString.call(value) === '[object ArrayBuffer]') {
					const bytes = isView
						? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
						: new Uint8Array(value);
					return {
						constructor: isView ? 'Uint8Array' : 'ArrayBuffer',
						data: Array.from(bytes),
						flag: 'FLAG_TYPED_ARRAY'
					};
				}
				else if (Array.isArray(value)) {
					return value.map(parseObject);
				}
				else if (typeof value === 'object' && value !== null) {
					let o = {};
					for (let i in value) {
						if (typeof value[i] !== 'function') {
							o[i] = parseObject(value[i]);
						}
					}
					return o;
				}
				return value;
			};
			return JSON.stringify(parseObject(obj));
		},
		unserialize: function (jsonStr) {
			return JSON.parse(jsonStr, function (key, value) {
				try {
					if (value.hasOwnProperty('flag') && value.flag === 'FLAG_TYPED_ARRAY') {
						if (value.constructor === 'ArrayBuffer')
							return new Uint8Array(value.data).buffer;
						return new cWindow[value.constructor](value.data);
					}
				} catch (e) { }
				return value;
			});
		}
	};

	// Linux AuthenticatorAssertionResponse
	let LinuxAuthenticatorAssertionResponse = function () {
		return (class extends (class Dummy { }) {
			constructor(obj) {
				super(obj);
				this.clientDataJSON = obj.clientDataJSON;
				this.authenticatorData = obj.authenticatorData;
				this.signature = obj.signature;
				this.userHandle = obj.userHandle;

				if (obj.patch !== false)
					this['__proto__']['__proto__'] = cWindow.AuthenticatorAssertionResponse.prototype;
			}
			get [Symbol.toStringTag]() {
				return 'AuthenticatorAssertionResponse';
			}
		});
	};

	// Linux AuthenticatorAttestationResponse
	let LinuxAuthenticatorAttestationResponse = function () {
		return (class extends (class Dummy { }) {
			constructor(obj) {
				super(obj);
				this.clientDataJSON = obj.clientDataJSON;
				this.attestationObject = obj.attestationObject;

				if (obj.patch !== false)
					this['__proto__']['__proto__'] = cWindow.AuthenticatorAttestationResponse.prototype;
			}
			getAuthenticatorData() { return null; }
			getPublicKey() { return null; }
			getPublicKeyAlgorithm() { return null; }
			getTransports() { return []; }
			get [Symbol.toStringTag]() {
				return 'AuthenticatorAttestationResponse';
			}
		});
	};

	// Linux PublicKeyCredential
	let LinuxPublicKeyCredential = function () {
		let priv = Symbol('private');

		return (class extends (class Dummy { }) {
			constructor(obj) {
				super();
				this.type = 'public-key';
				this.id = obj.id;
				this.rawId = obj.rawId;
				this.response =
					obj.response && obj.response.authenticatorData ? new (LinuxAuthenticatorAssertionResponse())(obj.response) :
						obj.response && obj.response.attestationObject ? new (LinuxAuthenticatorAttestationResponse())(obj.response) :
							null;
				this[priv] = {};
				this[priv].extensions = typeof obj.getClientExtensionResults == 'function' ?
					obj.getClientExtensionResults() :
					obj.getClientExtensionResults || {};

				if (obj.patch !== false)
					this['__proto__']['__proto__'] = cWindow.PublicKeyCredential.prototype;
			}

			getClientExtensionResults() {
				return this[priv].extensions;
			}
			get [Symbol.toStringTag]() {
				return 'PublicKeyCredential';
			}
		});
	};

	// In a frame embedded by another origin the browser has to enforce its rules itself
	let foreignFrame = false;
	for (let w = cWindow; w !== w.parent && !foreignFrame; w = w.parent) {
		try {
			foreignFrame = w.parent.location.origin !== cWindow.location.origin;
		} catch (e) {
			foreignFrame = true;
		}
	}

	// Pages without WebAuthn (e.g. plain http) are left alone
	if (credentials && PKCredential && !foreignFrame) {
		WebAuthnLinux.init();
	}
	return WebAuthnLinux;
})(window, window.navigator.credentials, window.PublicKeyCredential);
