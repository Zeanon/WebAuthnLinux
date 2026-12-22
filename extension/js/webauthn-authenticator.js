/*
 * WebAuthnLinux (WebDevAuthn Derivative)
 * Fast Fingerprint Based Identity Verification On Linux
 *
 * Script: WebAuthn Authenticator
 *
 * Original Work by GramThanos
 * Modifications by Samveen
 */

// Virtual/Software FIDO2/WebAuthn Authenticator Device
// Able to register and authenticate with a server as a WebAuthn device
window.AuthnDevice = (function (localURL) {

	// Initialize authenticator attributes
	var AuthnDevice = function () {
		this.credential_id = null;
		this.public_key = null;
		this.private_key = null;
		this.aaguid = null;
		this.rp_id = null;
		this.user_handle = null;
		this.sign_count = -1;
		this.cose_key = null;
		this.localUrl = null;
		this.createdAt = null;
		this.storage = [];
		this.handleStorage = false;
		this.askmasterkey = false;
		// Optional async (entries) => entry, asked when several accounts match
		this.chooseCredential = null;
		this.userName = null;

		// Default AAGUID
		// 16-byte opaque authenticator identifier
		this.aaguid = new Uint8Array([
			0x8d, 0x4f, 0x3a, 0x21,
			0x72, 0x91, 0x4c, 0x55,
			0xa8, 0x93, 0x7e, 0x1b,
			0x62, 0x44, 0xf0, 0x9c
		]);

		// Initialize placeholders
		this.masterkey = null;
		this.masterkeysalt = new Uint8Array(16).buffer;
		this.legacyMasterkeySalt = null;
		this.legacyDerivedKey = null;

		// Counter timer
		this.counterIncreaseEveryMs = 250;

		// Testing parameters (restored after accidential removal)
		this.testing = {
			challenge: false,
			userId: false,
			freezeSigCounter: false,
			freezeUserVerificationFlag: false,
			relayPartyID: false,
			origin: false,
			userHandle: false,
			algorithm: false,
			forceResidentKey: false,
			aaguid: false
		};
	};

	// Set testing parameter
	// e.g. authenticator.doTesting('challenge', window.btoa('fake-challenge')); // User Handle (in base64)
	// e.g. authenticator.doTesting('freezeSigCounter', 1); // Freeze authenticator signing counter to 1
	// e.g. authenticator.doTesting('freezeUserVerificationFlag', 1); // Set UV value to 1
	// e.g. authenticator.doTesting('relayPartyID', 'example.com'); // Relay Party ID
	// e.g. authenticator.doTesting('origin', 'https://example.com'); // Origin
	// e.g. authenticator.doTesting('userHandle', window.btoa('gramthanos@gmail.com')); // User Handle (in base64)
	// e.g. authenticator.doTesting('userHandle', Uint8Array.from('gramthanos@gmail.com', c=>c.charCodeAt(0))); // User Handle (in Uint8Array)
	// e.g. authenticator.doTesting('algorithm', -7); // Signature Algorithm (ECDSA w/ SHA-256)
	// e.g. authenticator.doTesting('forceResidentKey', true); // Generate only resident keys
	// e.g. authenticator.doTesting('aaguid', ''); // Set another AAGUID
	AuthnDevice.prototype.doTesting = function (id, value) {
		if (!this.testing.hasOwnProperty(id)) return;
		this.testing[id] = value;
	};

	// Set an other master key
	AuthnDevice.prototype.setMasterKey = function (masterkey, salt = null, iterations = 100000) {
		this.masterkey = masterkey;
		this.lastMasterkey = masterkey; // Keep it for legacy derivations if needed
		if (salt) this.masterkeysalt = salt;
		this.derivedKey = null;
		this.legacyDerivedKey = null;
		this.masterkeyIterations = iterations;
	};
	// Clear master key
	AuthnDevice.prototype.clearMasterKey = function () {
		this.masterkey = null;
		// this.lastMasterkey remains if derivedKey is needed later?
		// Actually, PBKDF2 needs the password. If we clear it, we can't derive it again.
		// But _getDerivedKey is called when the masterKey is set.
	};
	// Always Ask Master Key
	AuthnDevice.prototype.alwaysAskMasterKey = function (value) {
		if (value === false) {
			this.askmasterkey = false;
		}
		else {
			this.askmasterkey = true;
			this.clearMasterKey();
		}
	};

	// Set the relay party URL if not by the options
	AuthnDevice.prototype.setLocalUrl = function (url) {
		this.localUrl = url;
	};

	AuthnDevice.prototype._updateCounter = function () {
		if (this.counterIncreaseEveryMs > 0) {
			// Math.floor((new Date('01/01/2156').getTime() - new Date('01/01/2020').getTime())/1000) < 4294967295
			// Increase every 1000ms ~= 136 years - 2156
			// Increase every  500ms ~=  68 years - 2088
			// Increase every  250ms ~=  34 years - 2054
			// Increase every  100ms ~=  13 years - 2033
			this.sign_count = Math.floor((new Date().getTime() - this.createdAt) / this.counterIncreaseEveryMs) + 1;
		}
		else {
			this.sign_count++;
		}
	};

	AuthnDevice.prototype._getSignCount = function () {
		// Testing: Freeze Signing Counter
		if (Number.isInteger(this.testing.freezeSigCounter))
			return this.testing.freezeSigCounter;
		// Return counter
		return this.sign_count;
	};

	AuthnDevice.prototype._getAAGUID = function () {
		// Testing: custom aaguid
		if (this.testing.aaguid) {
			if (typeof this.testing.aaguid === 'string') {
				let guid = this.testing.aaguid;
				// AAGUID based on ASCII chars (only for testing)
				if (guid.length == 16) {
					return window.authnTools.base64urlToUint8Array(
						window.authnTools.stringToBase64url(guid)
					);
				}
				// AAGUID based on GUID string
				else if (guid.match(/^[0-9a-f\-]+$/i) && guid.replace(/-/g, '').length === 32) {
					return window.authnTools.hexToUint8Array(guid.replace(/-/g, ''));
				}
			}
		}
		// Return aaguid
		return this.aaguid;
	};

	AuthnDevice.prototype._getDerivedKey = async function (useLegacySalt = false) {
		if (useLegacySalt && !this.legacyMasterkeySalt) return null;

		let targetDerivedKey = useLegacySalt ? 'legacyDerivedKey' : 'derivedKey';
		let targetSalt = useLegacySalt ? this.legacyMasterkeySalt : this.masterkeysalt;

		if (!this[targetDerivedKey]) {
			if (!this.masterkey && !this.lastMasterkey) {
				throw new Error('No master key provided');
			}

			// If we cleared masterkey but need it for legacy, we use lastMasterkey
			let keyMaterial = this.masterkey || this.lastMasterkey;

			// Import given master key
			let masterkey = await window.crypto.subtle.importKey(
				'raw',
				new TextEncoder().encode(keyMaterial),
				'PBKDF2',
				false,
				['deriveBits', 'deriveKey']
			);

			// Derive key from master key
			this[targetDerivedKey] = await window.crypto.subtle.deriveKey(
				{
					'name': 'PBKDF2',
					salt: targetSalt,
					'iterations': this.masterkeyIterations,
					'hash': 'SHA-256'
				},
				masterkey,
				{
					'name': 'AES-GCM',
					'length': 256
				},
				true,
				['encrypt', 'decrypt']
			);
		}
		return this[targetDerivedKey];
	};

	// The provided info will be encrypted using the master key and the
	AuthnDevice.prototype._generateKeyId = async function () {
		// Prepare data for encryption
		let data = {
			v: 1,                                                         // Version
			r: this.rp_id,                                                // Replay Party ID
			u: window.authnTools.uint8ArrayToBase64url(this.user_handle), // User handle
			c: this.createdAt.toString(36)                                // Creation Date
		};
		data = await Algorithms.CryptoKeyWrap(this.private_key, data);
		data = JSON.stringify(data);
		// Parse data to bytes (ensure that all data are bytes)
		data = data.replace(/[\u007F-\uFFFF]/g, function (chr) {
			return "\\u" + ("0000" + chr.charCodeAt(0).toString(16)).substr(-4)
		});
		data = new Uint8Array(data.split('').map(function (c) { return c.charCodeAt(0); }));
		// Prepare an IV
		let iv = window.crypto.getRandomValues(new Uint8Array(12));
		// You are going to use AES authenticated encryption
		let key = await this._getDerivedKey();
		let cipher = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, data);
		// Combine IV and CipherText
		let r = new Uint8Array(iv.byteLength + cipher.byteLength);
		r.set(new Uint8Array(iv), 0);
		r.set(new Uint8Array(cipher), iv.byteLength);

		this.credential_id = r.buffer;
	};

	AuthnDevice.prototype._retrieveFromKeyId = async function (keyid) {
		let data = null;
		// Retrieve iv
		let cipher = new Uint8Array(keyid);
		let iv = cipher.slice(0, 12).buffer;
		// Decode AES
		let key = await this._getDerivedKey();
		let message = null;
		try {
			message = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, cipher.slice(12, cipher.length).buffer);
		} catch (e) {
			// Try legacy salt if decryption fails
			if (this.legacyMasterkeySalt) {
				try {
					let legacyKey = await this._getDerivedKey(true);
					if (legacyKey) {
						message = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv }, legacyKey, cipher.slice(12, cipher.length).buffer);
					}
				} catch (ee) {
				}
			}

			if (!message) {
				return false;
			}
		}

		try {
			// Parse bytes to JSON
			message = Array.from(new Uint8Array(message)).map(function (c) { return String.fromCharCode(c); }).join('');
			data = JSON.parse(message);
		} catch (e) {
			return false;
		}
		// Check if values do not exist
		if (
			!data.hasOwnProperty('v') ||
			!data.hasOwnProperty('r') ||
			!data.hasOwnProperty('u') ||
			!data.hasOwnProperty('k') ||
			!data.hasOwnProperty('a') ||
			!data.hasOwnProperty('c') ||
			data.v > 1
		) return false;
		// Relay Party should be the same
		if (data.r !== this.rp_id)
			return false;
		// Import key
		let key_pair = await Algorithms.CryptoKeyUnWrap(data);
		if (!key_pair) return false;
		this.private_key = key_pair.private_key;
		this.public_key = key_pair.public_key;
		// Save the keyid
		this.credential_id = keyid;
		// Save User handle
		this.user_handle = window.authnTools.base64urlToUint8Array(data.u);

		// Testing: User Handle
		if (this.testing.userHandle) {
			if (this.testing.userHandle instanceof ArrayBuffer) {
				this.user_handle = this.testing.userHandle;
			}
			else if (typeof this.testing.userHandle === 'string') {
				this.user_handle = window.authnTools.base64urlToUint8Array(this.testing.userHandle);
			}
		}

		// Save created time
		this.createdAt = parseInt(data.c, 36);
		// Key retrieved
		return true;
	}

	AuthnDevice.prototype._generateCOSEKey = async function () {
		// Prepare COSE
		this.cose_key = await Algorithms.CryptoKey2COSEKey(this.public_key);
	};

	AuthnDevice.prototype._cred_init = async function (rp_id, user_handle = null, key_id = null, alg = null) {
		// Set Relay Party ID
		this.rp_id = rp_id;
		// Set User Handle
		this.user_handle = user_handle;

		// If no Key ID was given
		if (key_id === null) {
			// Generate credentials
			let key_pair = await Algorithms.GenerateCryptoKey(alg);
			this.public_key = key_pair.public_key;
			this.private_key = key_pair.private_key;
			// Set creation time
			this.createdAt = new Date().getTime();
			// Update counter
			this._updateCounter();
			// Generate Key Id that can be used to initialize the authenticator
			await this._generateKeyId();
		}

		// If key was given
		else {
			// Try to initialize authenticator from keyid
			let valid = await this._retrieveFromKeyId(key_id);
			//console.log('Is valid key', valid, key_id);
			if (!valid) return false;
			// Update counter
			this._updateCounter();
		}

		// Generate COSE key format
		await this._generateCOSEKey();
		// Update counter
		this._updateCounter();
		return true;

		//this.credential_id = new Uint8Array(32);
		//window.crypto.getRandomValues(this.credential_id);
	};

	AuthnDevice.prototype._updateStorage = async function (mutate) {
		const update = async () => {
			if (this.handleStorage) this.storage = await this.handleStorage();
			mutate(this.storage);
			if (this.handleStorage) await this.handleStorage(this.storage);
		};
		return navigator.locks ? navigator.locks.request('system_credentials', update) : update();
	};

	AuthnDevice.prototype._saveResidentKey = async function (host, discoverable = true) {
		// Get wrapped key and generate hash as id
		let wrappedKey = this.credential_id;
		// Resident keys use a hash of the credential id as a credential id
		this.credential_id = await window.crypto.subtle.digest('SHA-256', this.credential_id);
		const entry = {
			host: host,
			discoverable,
			keyid: window.authnTools.uint8ArrayToBase64url(new Uint8Array(this.credential_id)),
			masterKeySalt: window.authnTools.uint8ArrayToBase64url(this.masterkeysalt),
			wrappedKey: window.authnTools.uint8ArrayToBase64url(new Uint8Array(wrappedKey)),

			userHandle: this.user_handle
				? window.authnTools.uint8ArrayToBase64url(new Uint8Array(this.user_handle))
				: null,
			userName: this.userName || null,

			// Credential management metadata
			created: Date.now(),
			lastUsed: null,
			signCount: 0
		};
		// Persist
		await this._updateStorage(list => {
			// An authenticator keeps one discoverable passkey per account: the new one replaces it
			if (discoverable && entry.userHandle) {
				for (let i = list.length - 1; i >= 0; i--) {
					if (list[i].host === host && list[i].userHandle === entry.userHandle && list[i].discoverable !== false) {
						// Keep the name the user gave the account
						if (list[i].label) entry.label = list[i].label;
						list.splice(i, 1);
					}
				}
			}
			list.push(entry);
		});
	};

	AuthnDevice.prototype._cred_init_with_ResidentKey = async function (rp_id, user_handle = null, key_id = null) {
		if (this.handleStorage) this.storage = await this.handleStorage();

		// Normalise key_id for storage comparison
		if (key_id !== null && typeof key_id !== 'string') {
			key_id = window.authnTools.uint8ArrayToBase64url(new Uint8Array(key_id));
		}

		// Newest first
		const matches = this.storage
			.filter(entry => entry.host === rp_id && (key_id === null ? entry.discoverable !== false : entry.keyid === key_id))
			.reverse();
		if (matches.length === 0) return false;

		// Several accounts on one site: let the user choose
		const credentials = key_id === null && matches.length > 1 && this.chooseCredential
			? await this.chooseCredential(matches)
			: matches[0];

		this.currentCredential = credentials;
		await this._updateStorage(list => {
			const entry = list.find(item => item.keyid === credentials.keyid);
			if (entry) entry.lastUsed = Date.now();
		});

		let wrappedKey = window.authnTools.base64urlToUint8Array(credentials.wrappedKey);
		// Restore key salt
		this.masterkeysalt = window.authnTools.base64urlToUint8Array(credentials.masterKeySalt);
		if (!await this._cred_init(rp_id, user_handle, wrappedKey)) return false;

		// Resident keys use a different credential id than the original credential id
		this.credential_id = key_id === null
			? new Uint8Array(await window.crypto.subtle.digest('SHA-256', wrappedKey))
			: window.authnTools.base64urlToUint8Array(key_id);
		return true;
	};

	AuthnDevice.prototype._concatUint8Arrays = function () {
		let list = [...arguments];
		let bytes = 0;
		for (let i = 0; i < list.length; i++) {
			bytes += list[i].length;
		}
		let array = new Uint8Array(bytes);
		for (let i = list.length - 1; i >= 0; i--) {
			bytes -= list[i].length;
			array.set(list[i], bytes);
		}
		return array;
	};

	AuthnDevice.prototype._flags = function (flags) {
		/**
		 * WebAuthn authenticator data flags:
		 * Bit 0: User Present (UP)
		 * Bit 1: Reserved for future use (RFU1)
		 * Bit 2: User Verified (UV)
		 * Bit 3: Backup Eligible (BE)
		 * Bit 4: Backup State (BS)
		 * Bit 5: Reserved for future use (RFU2)
		 * Bit 6: Attested credential data included (AT)
		 * Bit 7: Extension data included (ED)
		 */

		// Testing: Freeze User Verification
		if (Number.isInteger(this.testing.freezeUserVerificationFlag)) {
			flags['uv'] = this.testing.freezeUserVerificationFlag > 0;
		}

		let value = 0;

		if (flags.up) value |= (1 << 0);
		if (flags.uv) value |= (1 << 2);
		if (flags.be) value |= (1 << 3);
		if (flags.bs) value |= (1 << 4);
		if (flags.at) value |= (1 << 6);
		if (flags.ed) value |= (1 << 7);

		return value;
	};

	AuthnDevice.prototype.create = async function (options, _origin) {
		// Check input
		if (!options || !options.publicKey) {
			throw new Error('Invalid options were given');
		}
		// Check if challenge exists
		if (!options.publicKey.challenge) {
			throw new Error('No challenge was given');
		}

		// Without a list the standard says to assume ES256 and RS256
		let pubKeyCredParams = options.publicKey.pubKeyCredParams?.length
			? options.publicKey.pubKeyCredParams
			: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }];
		// Testing: Algorithm
		if (Number.isInteger(this.testing.algorithm)) {
			pubKeyCredParams = [{ alg: this.testing.algorithm, type: 'public-key' }];
		}

		// Check credentials algorithm
		let algs = Algorithms.Supported(pubKeyCredParams);
		if (algs.length < 1) throw new Error('Requested pubKeyCredParams does not contain supported type');
		let keyPairAlg = algs[0].alg;

		// Check if Resident Key (Discoverable Credential) is required or preferred.
		// Newer WebAuthn uses residentKey while older implementations use requireResidentKey.
		let requestResidentKey = false;
		if (options.publicKey.authenticatorSelection) {
			let selection = options.publicKey.authenticatorSelection;
			requestResidentKey =
			selection.requireResidentKey === true ||
			selection.residentKey === "required" ||
			selection.residentKey === "preferred";
		}

		if (this.testing.forceResidentKey) requestResidentKey = true;

		// Calcualte RP ID and origin's effective domain
		let origin = (() => {
			if (_origin)
				try { return new URL(_origin).origin; } catch (e) { };
			if (this.localUrl)
				try { return new URL(this.localUrl).origin; } catch (e) { };
			if (options.publicKey && options.publicKey.rp && options.publicKey.rp.id)
				try { return new URL('https://' + options.publicKey.rp.id).origin; } catch (e) { };
			return new URL(localURL).origin;
		})();

		// Testing: Origin
		if (this.testing.origin) {
			origin = new URL(this.testing.origin).origin;
		}

		let rpid = (() => {
			if (options.publicKey && options.publicKey.rp && options.publicKey.rp.id)
				try { return new URL('https://' + options.publicKey.rp.id).hostname; } catch (e) { };
			if (this.localUrl)
				try { return new URL(this.localUrl).hostname; } catch (e) { };
			return new URL(origin).hostname;
		})();

		// Testing: Relay Party ID
		if (this.testing.relayPartyID) {
			rpid = new URL('https://' + this.testing.relayPartyID).hostname;
		}

		let userId = options.publicKey.user.id;

		// Always work with a Uint8Array
		if (userId instanceof ArrayBuffer) userId = new Uint8Array(userId);

		// Testing override
		if (this.testing.userId) {
			if (this.testing.userId instanceof ArrayBuffer) {
				userId = new Uint8Array(this.testing.userId);
			}
			else if (this.testing.userId instanceof Uint8Array) {
				userId = this.testing.userId;
			}
			else if (typeof this.testing.userId === 'string') {
				userId = window.authnTools.base64urlToUint8Array(this.testing.userId);
			}
		}

		// Refuse to register twice for an account the site already knows
		for (const excluded of options.publicKey.excludeCredentials || []) {
			if (excluded.type !== 'public-key' || !excluded.id) continue;
			const id = window.authnTools.uint8ArrayToBase64url(new Uint8Array(excluded.id));
			if (this.handleStorage) this.storage = await this.handleStorage();
			if (this.storage.some(entry => entry.host === rpid && entry.keyid === id)
				|| await this._cred_init(rpid, null, excluded.id)) {
				throw new DOMException('This device is already registered for this account', 'InvalidStateError');
			}
		}

		// Prepare new key
		this.userName = options.publicKey.user.name;
		await this._cred_init(rpid, userId, null, keyPairAlg);

		// Determine whether to save as a discoverable (resident) credential
		const resident = options.publicKey.authenticatorSelection?.residentKey;

		const shouldSave =
		requestResidentKey ||
		resident === "preferred" ||
		resident === "required";

		// Save resident key
		// A wrapped RSA key is longer than the 1023 bytes allowed for a credential id,
		// so it is stored here too, but not offered as a discoverable account
		if (shouldSave || this.credential_id.byteLength > 1023) await this._saveResidentKey(rpid, shouldSave);

		// Get credential id
		let credential_id = new Uint8Array(this.credential_id);

		let challenge = options.publicKey.challenge;
		if (this.testing.challenge) {
			if (this.testing.challenge instanceof ArrayBuffer) {
				challenge = this.testing.challenge;
			}
			else if (typeof this.testing.challenge === 'string') {
				challenge = window.authnTools.base64urlToUint8Array(this.testing.challenge);
			}
		}

		// Generate response
		let client_data = {
			'type': 'webauthn.create',
			'challenge': window.authnTools.uint8ArrayToBase64url(challenge),
			'origin': origin,
			'crossOrigin': false
		}
		//console.log(client_data);
		client_data = JSON.stringify(client_data);
		client_data = new TextEncoder().encode(client_data);

		// hash the message
		let rp_id_hash = new Uint8Array(await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(this.rp_id)));
		let flags = new Uint8Array([this._flags({ uv: true, up: true, at: true })]);
		let sign_count = window.authnTools.intToUint8Array(this._getSignCount(), 4, true);
		let credential_id_length = window.authnTools.intToUint8Array(credential_id.length, 2, true);
		let cose_key = new Uint8Array(window.CBOR.encode(this.cose_key));
		let authData = this._concatUint8Arrays(rp_id_hash, flags, sign_count, this._getAAGUID(), credential_id_length, credential_id, cose_key);

		// Attestation object
		let attestation_object = {
			'fmt': 'none',
			'attStmt': {},
			'authData': authData
		};

		// Self attestation only: a certificate from a key of this installation would
		// let sites recognise the user across each other
		if (['indirect', 'direct', 'enterprise'].includes(options.publicKey.attestation)) {
			let client_data_hash = new Uint8Array(await crypto.subtle.digest('SHA-256', client_data));
			let signatureData = this._concatUint8Arrays(authData, client_data_hash);

			attestation_object.fmt = 'packed';
			attestation_object.attStmt = {
				'alg': Algorithms.CryptoKey2Code(this.private_key),
				'sig': await Algorithms.Sign(this.private_key, signatureData, this.public_key)
			};
		}

		// Clear master key if not needed
		if (this.askmasterkey) this.clearMasterKey();

		// Return Credentials
		const credential = new (VirtualPublicKeyCredential())({
			'id': window.authnTools.uint8ArrayToBase64url(credential_id),
			'rawId': credential_id.buffer.slice(0),
			'response': {
				'attestationObject': window.CBOR.encode(attestation_object),
				'clientDataJSON': client_data.buffer
			},
			'type': 'public-key',

			// Extensions
			'getClientExtensionResults': options.publicKey.extensions?.credProps ? { credProps: { rk: shouldSave } } : {}
		});

		let spki = null;
		try { spki = await crypto.subtle.exportKey('spki', this.public_key); } catch (e) { /* no SPKI form (FALCON) */ }
		Object.assign(credential.response, {
			authenticatorData: authData.slice().buffer,
			publicKey: spki,
			publicKeyAlgorithm: keyPairAlg
		});
		return credential;
	};

	AuthnDevice.prototype.get = async function (options, _origin) {
		// Check input
		if (!options || !options.publicKey) {
			throw new Error('Invalid options were given');
		}
		// Check if challenge exists
		if (!options.publicKey.challenge) {
			throw new Error('No challenge was given');
		}

		// Calcualte RP ID and origin's effective domain
		let origin = (() => {
			if (_origin)
				try { return new URL(_origin).origin; } catch (e) { };
			if (this.localUrl)
				try { return new URL(this.localUrl).origin; } catch (e) { };
			if (options.publicKey && options.publicKey.rpId)
				try { return new URL('https://' + options.publicKey.rpId).origin; } catch (e) { };
			return new URL(localURL).origin;
		})();

		// Testing: Origin
		if (this.testing.origin) {
			origin = new URL(this.testing.origin).origin;
		}

		let rpid = (() => {
			if (options.publicKey && options.publicKey.rpId)
				try { return new URL('https://' + options.publicKey.rpId).hostname; } catch (e) { };
			if (this.localUrl)
				try { return new URL(this.localUrl).hostname; } catch (e) { };
			return new URL(origin).hostname;
		})();

		// Testing: Relay Party ID
		if (this.testing.relayPartyID) {
			rpid = new URL('https://' + this.testing.relayPartyID).hostname;
		}

		// Check allowCredentials credentials
		if (! await (async (params) => {
			// If given keys
			if (params && params.length > 0) {
				// Check the given credentials
				for (let i = params.length - 1; i >= 0; i--) {
					if (
						params[i].type == 'public-key' &&
						params[i].id &&
						await this._cred_init(rpid, null, params[i].id)
					)
						return true;
				}
				// Check the resident credentials by id
				for (let i = params.length - 1; i >= 0; i--) {
					if (
						params[i].type == 'public-key' &&
						params[i].id &&
						await this._cred_init_with_ResidentKey(rpid, null, params[i].id)
					)
						return true;
				}
				return false;
			}
			// No list given: any discoverable credential of this site
			return await this._cred_init_with_ResidentKey(rpid);
		})(options.publicKey.allowCredentials)) {
			throw new Error('No authenticator found for the requested allowCredentials');
		}

		// Generate Authenticator Data
		let rp_id_hash = new Uint8Array(await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(this.rp_id)));
		let flags = new Uint8Array([this._flags({ uv: true, up: true })]);
		let currentSignCount = this._getSignCount();
		let sign_count = window.authnTools.intToUint8Array(currentSignCount,4,true);
		let authData = this._concatUint8Arrays(rp_id_hash, flags, sign_count);

		// Update credential management metadata
		if (this.currentCredential) {
			const usedKeyid = this.currentCredential.keyid;
			await this._updateStorage(list => {
				const entry = list.find(item => item.keyid === usedKeyid);
				if (entry) {
					entry.signCount = currentSignCount;
					entry.lastUsed = Date.now();
				}
			});
		}

		// Testing: Relay Party ID
		if (this.testing.relayPartyID) {
			origin = new URL('https://' + this.testing.relayPartyID).origin;
		}

		let challenge = options.publicKey.challenge;
		if (this.testing.challenge) {
			if (this.testing.challenge instanceof ArrayBuffer) {
				challenge = this.testing.challenge;
			}
			else if (typeof this.testing.challenge === 'string') {
				challenge = window.authnTools.base64urlToUint8Array(this.testing.challenge);
			}
		}

		// Generate Client Data
		let client_data = JSON.stringify({
			'type': 'webauthn.get',
			'challenge': window.authnTools.uint8ArrayToBase64url(challenge),
			'origin': origin,
			'crossOrigin': false
		});
		client_data = new TextEncoder().encode(client_data);

		// Generate signature
		let client_data_hash = new Uint8Array(await crypto.subtle.digest('SHA-256', client_data));
		let signatureData = this._concatUint8Arrays(authData, client_data_hash);
		let signature = await Algorithms.Sign(this.private_key,signatureData,this.public_key);

		// Clear master key if not needed
		if (this.askmasterkey) this.clearMasterKey();

		// Return Credentials
		return new (VirtualPublicKeyCredential())({
			'id': window.authnTools.uint8ArrayToBase64url(this.credential_id),
			'rawId': this.credential_id instanceof ArrayBuffer
				? this.credential_id
				: this.credential_id.buffer.slice(
				this.credential_id.byteOffset,
				this.credential_id.byteOffset + this.credential_id.byteLength
			),
			'response': {
				'authenticatorData': authData.buffer.slice(authData.byteOffset,authData.byteOffset + authData.byteLength),
				'userHandle': this.user_handle.buffer.slice(this.user_handle.byteOffset,this.user_handle.byteOffset + this.user_handle.byteLength),
				'signature': signature.buffer.slice(signature.byteOffset,signature.byteOffset + signature.byteLength),
				'clientDataJSON': client_data.buffer.slice(client_data.byteOffset,client_data.byteOffset + client_data.byteLength),
			},
			'type': 'public-key',

			// Extensions
			'getClientExtensionResults': {}
		});
	};

	// Algorithm
	let Algorithms = {
		CryptoKey2Code: function (key) {
			if (key.algorithm.name == 'ECDSA') {
				if (key.algorithm.namedCurve == 'P-256') return -7;  // (-7) ECDSA w/ SHA-256
				if (key.algorithm.namedCurve == 'P-384') return -35; // (-35) ECDSA w/ SHA-384
				if (key.algorithm.namedCurve == 'P-521') return -36; // (-36) ECDSA w/ SHA-512
				return null;
			}
			if (key.algorithm.name == 'RSA-PSS' && key.algorithm.hash) {
				if (key.algorithm.hash.name == 'SHA-256') return -37; // (-37) RSASSA-PSS w/ SHA-256
				if (key.algorithm.hash.name == 'SHA-384') return -38; // (-38) RSASSA-PSS w/ SHA-384
				if (key.algorithm.hash.name == 'SHA-512') return -39; // (-39) RSASSA-PSS w/ SHA-512
				return null;
			}
			if (key.algorithm.name == 'RSASSA-PKCS1-v1_5' && key.algorithm.hash) {
				if (key.algorithm.hash.name == 'SHA-1') return -65535; // (-65535) RSASSA-PKCS1-v1_5 using SHA-1
				if (key.algorithm.hash.name == 'SHA-256') return -257; // (-257) RSASSA-PKCS1-v1_5 using SHA-256
				if (key.algorithm.hash.name == 'SHA-384') return -258; // (-258) RSASSA-PKCS1-v1_5 using SHA-384
				if (key.algorithm.hash.name == 'SHA-512') return -259; // (-259) RSASSA-PKCS1-v1_5 using SHA-512
				return null;
			}
			if (key.algorithm.name == 'FALCON' && key.algorithm.n) {
				if (key.algorithm.n == 256) return -66777; // (-66777) FALCON 256 bit
				if (key.algorithm.n == 512) return -66778; // (-66778) FALCON 512 bit
				if (key.algorithm.n == 1024) return -66779; // (-66779) FALCON 1024 bit
				return null;
			}

			throw new Error('Unknown key was given.');
		},
		Code2CryptoKeyType: function (code) {
			if (isNaN(code) && code.algorithm) return code.algorithm;

			if (code == -7) return { name: 'ECDSA', namedCurve: 'P-256' };
			if (code == -35) return { name: 'ECDSA', namedCurve: 'P-384' };
			if (code == -36) return { name: 'ECDSA', namedCurve: 'P-521' };

			if (code == -37) return { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-256' } };
			if (code == -38) return { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-384' } };
			if (code == -39) return { name: 'RSA-PSS', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-512' } };

			if (code == -65535) return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-1' } };
			if (code == -257) return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-256' } };
			if (code == -258) return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-384' } };
			if (code == -259) return { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([0x01, 0x00, 0x01]), hash: { name: 'SHA-512' } };

			if (code == -66777) return { name: 'FALCON', n: 256 };
			if (code == -66778) return { name: 'FALCON', n: 512 };
			if (code == -66779) return { name: 'FALCON', n: 1024 };

			return null;
		},
		CryptoKeyWrap: async function (key, data = {}) {
			// Get algorithm
			let alg = this.CryptoKey2Code(key);
			data.a = alg;
			// Export key
			let jwkPrivateKey = await crypto.subtle.exportKey('jwk', key);

			if (
				alg == -7 ||	// (-7) ECDSA w/ SHA-256
				alg == -35 ||	// (-35) ECDSA w/ SHA-384
				alg == -36		// (-36) ECDSA w/ SHA-512
			)
				data.k = {
					d: jwkPrivateKey.d,
					x: jwkPrivateKey.x,
					y: jwkPrivateKey.y
				};

			else if (
				alg == -37 ||	// (-37) RSASSA-PSS w/ SHA-256
				alg == -38 ||	// (-38) RSASSA-PSS w/ SHA-384
				alg == -39		// (-39) RSASSA-PSS w/ SHA-512
			)
				data.k = {
					d: jwkPrivateKey.d,
					dp: jwkPrivateKey.dp,
					dq: jwkPrivateKey.dq,
					e: jwkPrivateKey.e,
					n: jwkPrivateKey.n,
					p: jwkPrivateKey.p,
					q: jwkPrivateKey.q,
					qi: jwkPrivateKey.qi
				};

			else if (
				alg == -65535 ||	// (-65535) RSASSA-PKCS1-v1_5 using SHA-1
				alg == -257 ||		// (-257) RSASSA-PKCS1-v1_5 using SHA-256
				alg == -258 ||		// (-258) RSASSA-PKCS1-v1_5 using SHA-384
				alg == -259			// (-259) RSASSA-PKCS1-v1_5 using SHA-512
			)
				data.k = {
					d: jwkPrivateKey.d,
					dp: jwkPrivateKey.dp,
					dq: jwkPrivateKey.dq,
					e: jwkPrivateKey.e,
					n: jwkPrivateKey.n,
					p: jwkPrivateKey.p,
					q: jwkPrivateKey.q,
					qi: jwkPrivateKey.qi
				};

			else if (
				alg == -66777 ||	// (-66777) FALCON 256 bit
				alg == -66778 ||	// (-66778) FALCON 512 bit
				alg == -66779		// (-66779) FALCON 1024 bit
			)
				data.k = {
					d: jwkPrivateKey.d,
					p: jwkPrivateKey.p
				};

			// Error
			else throw new Error('Key wrapping failed, unknown private key type.');

			return data;
		},
		CryptoKeyUnWrap: async function (data) {
			let type = this.Code2CryptoKeyType(data.a);

			if (type.name == 'ECDSA') {
				// Key missing values
				data.k.crv = type.namedCurve;
				data.k.ext = true;
				data.k.kty = 'EC';
				// Import as private key
				data.k.key_ops = ['sign'];
				let private_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['sign']);
				// Import as public key
				data.k.key_ops = ['verify'];
				delete data.k.d;
				let public_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['verify']);
				// Return data
				return { private_key, public_key };
			}
			if (type.name == 'RSA-PSS') {
				// Key missing values
				data.k.alg = type.hash.name.replace('SHA-', 'PS');
				data.k.ext = true;
				data.k.kty = 'RSA';
				// Import as private key
				data.k.key_ops = ['sign'];
				let private_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['sign']);
				// Import as public key
				data.k.key_ops = ['verify'];
				delete data.k.d;
				delete data.k.dp;
				delete data.k.dq;
				delete data.k.p;
				delete data.k.q;
				delete data.k.qi;
				let public_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['verify']);
				// Return data
				return { private_key, public_key };
			}
			if (type.name == 'RSASSA-PKCS1-v1_5') {
				// Key missing values
				data.k.alg = type.hash.name.replace('SHA-', 'RS');
				data.k.ext = true;
				data.k.kty = 'RSA';
				// Import as private key
				data.k.key_ops = ['sign'];
				let private_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['sign']);
				// Import as public key
				data.k.key_ops = ['verify'];
				delete data.k.d;
				delete data.k.dp;
				delete data.k.dq;
				delete data.k.p;
				delete data.k.q;
				delete data.k.qi;
				let public_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['verify']);
				// Return data
				return { private_key, public_key };
			}
			if (type.name == 'FALCON') {
				// Key missing values
				data.k.ext = true;
				data.k.kty = 'FLCN';
				// Import as private key
				data.k.key_ops = ['sign'];
				let private_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['sign']);
				// Import as public key
				data.k.key_ops = ['verify'];
				delete data.k.d;
				let public_key = await crypto.subtle.importKey('jwk', data.k, type, true, ['verify']);
				// Return data
				return { private_key, public_key };
			}

			return false;
		},

		CryptoKey2COSEKey: async function (key) {
			// Get algorithm
			let alg = this.CryptoKey2Code(key);
			let type = this.Code2CryptoKeyType(alg);
			if (!alg || !type) throw new Error('Key to COSE convertion failed, unknown public key type.');
			// Export public key
			let jwkPublicKey = await crypto.subtle.exportKey('jwk', key);

			// Prepare COSE
			let cose_key = new Map();

			if (type.name == 'ECDSA') {
				cose_key.set(1, 2);
				cose_key.set(3, alg);
				cose_key.set(-1, { 'P-256': 1, 'P-384': 2, 'P-521': 3 }[type.namedCurve]);
				cose_key.set(-2, window.authnTools.base64urlToUint8Array(jwkPublicKey.x));
				cose_key.set(-3, window.authnTools.base64urlToUint8Array(jwkPublicKey.y));
			}
			else if (type.name == 'RSA-PSS') {
				cose_key.set(1, 3);
				cose_key.set(3, alg);
				cose_key.set(-1, window.authnTools.base64urlToUint8Array(jwkPublicKey.n));
				cose_key.set(-2, window.authnTools.base64urlToUint8Array(jwkPublicKey.e));
			}
			else if (type.name == 'RSASSA-PKCS1-v1_5') {
				cose_key.set(1, 3);
				cose_key.set(3, alg);
				cose_key.set(-1, window.authnTools.base64urlToUint8Array(jwkPublicKey.n));
				cose_key.set(-2, window.authnTools.base64urlToUint8Array(jwkPublicKey.e));
			}
			else if (type.name == 'FALCON') {
				cose_key.set(1, 10);
				cose_key.set(3, alg);
				cose_key.set(-1, 1);
				cose_key.set(-2, window.authnTools.base64urlToUint8Array(jwkPublicKey.p));
			}

			return cose_key;
		},

		GenerateCryptoKey: async function (alg) {
			let type = this.Code2CryptoKeyType(alg);
			let pair = await crypto.subtle.generateKey(type, true, ['sign', 'verify']);
			return {
				public_key: pair.publicKey,
				private_key: pair.privateKey
			};
		},

		Supported: function (params) {
			let algs = [
				-7, -35, -36, // ECDSA
				-37, -38, -39, // RSA-PSS
				-65535, -257, -258, -259, // RSASSA-PKCS1-v1_5
				-66777, -66778, -66779 // FALCON custom
			];
			return params.filter(param => (param.type == 'public-key' && algs.includes(param.alg)));
		},

		Sign: async function (private_key, data, public_key) {
			let type = private_key.algorithm;

			if (type.name == 'ECDSA') {
				const hash = { 'P-256': 'SHA-256', 'P-384': 'SHA-384', 'P-521': 'SHA-512' }[type.namedCurve];
				// WebCrypto returns r||s, WebAuthn expects ASN.1 DER
				let rawSignature = await crypto.subtle.sign({ name: 'ECDSA', hash }, private_key, data);
				return ans1.parseSignatureECDSA(new Uint8Array(rawSignature));
			}
			else if (type.name == 'RSA-PSS') {
				// COSE requires a salt as long as the hash
				const saltLength = Number(type.hash.name.replace('SHA-', '')) / 8;
				let signature = await crypto.subtle.sign({ name: 'RSA-PSS', saltLength }, private_key, data);
				return new Uint8Array(signature);
			}
			else if (type.name == 'RSASSA-PKCS1-v1_5') {
				// ToDo Check
				let signature = await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, private_key, data);
				return new Uint8Array(signature);
			}
			else if (type.name == 'FALCON') {
				// ToDo Check
				let signature = await crypto.subtle.sign({ name: 'FALCON', n: type.n }, private_key, data);
				return new Uint8Array(signature);
			}

			throw new Error('Signature generation failed, unknown public key type.');
		}
	};

	// ASN.1 / DER
	let ans1 = {
		// ECDSA signature P1363 To ANS.1/DER
		parseSignatureECDSA: function (signature) {
			// Based on code from https://stackoverflow.com/a/53999909

			// Example WebCrypto Signatures - P1363/Raw format: r|s
			// 33e88305ee03ab8c3ff422b4a9c966e259c28042f6837caaa1dc6c1d9a77d1a47403f2410550fabf50ab6689cf613e01e601b9231d01a8853defff830d4266d3
			// 5fe33598dce02dffc853c5f1b2a7317d1070971f8fd6fe3770ad862021ed2edc597ac2fe73ec96b4c68923c523b334ba50288f7e9f75ede1f61d28cb28a82e3f
			// cf6f5c0310d0d71e794e047552d25c9ef0b12199503e12730039b384ba73f5df5c86a32be1134b941451eea8e89ad22cba8d2acf0bba44185c47ccacfeed5aa2

			// WebAuthn Signature - : ANS1/DER/RFC3279 format: 0x30|len(rest-of-payload)|0x02|len(r)|r|0x02|len(s)|s
			// Example signature from KeyID USB Key
			//"30 44 02 20 54076e6a4205e506c56530187be5afa5c2beb975810e86e43c1411ad42c1c45d   02 20 338369ccd67857b11405f3ecf15983fcf94edf111e141b182f9754628db1f8a6"
			// Example from https://crypto.stackexchange.com/questions/57731/ecdsa-signature-rs-to-asn1-der-encoding-question
			//"30 45 02 21 00B2B31575F8536B284410D01217F688BE3A9FAF4BA0BA3A9093F983E40D630EC7 02 20 22A7A25B01403CFF0D00B3B853D230F8E96FF832B15D4CCC75203CB65896A2D5"

			// Convert signature to hex string
			signature = new Uint8Array(signature);
			let signHex = Array.prototype.map.call(signature, function (x) {
				return ('00' + x.toString(16)).slice(-2);
			}).join('');

			// Extract R and S
			let r = signHex.substring(0, signHex.length / 2);
			let s = signHex.substring(signHex.length / 2);

			// Remove trailing zero bytes from R and S
			while (r.indexOf('00') === 0) r = r.substring(2);
			while (s.indexOf('00') === 0) s = s.substring(2);

			// First byte of R and S should be zero (positive integers) (0x01111111 = 127)
			if (parseInt(r.substring(0, 2), 16) > 127) r = '00' + r;
			if (parseInt(s.substring(0, 2), 16) > 127) s = '00' + s;

			// Hex string length as hex sting
			let length = (hex) => {
				return ('00' + (hex.length / 2).toString(16)).slice(-2).toString();
			}

			// Construct DER
			let payload = '02' + length(r) + r + '02' + length(s) + s;
			// Lengths from 128 on (P-521) need the long form
			let der = '30' + (payload.length / 2 > 127 ? '81' : '') + length(payload) + payload;

			// Convert to ArrayBuffer
			let signatureDER = new Uint8Array(Array.from(der.match(/.{2}/g)).map((h) => { return parseInt(h, 16); }));

			// Parse hex to ArrayBuffer
			return signatureDER;
		}
	};

	// Virtual AuthenticatorAssertionResponse
	// Based on: https://developer.mozilla.org/en-US/docs/Web/API/AuthenticatorAssertionResponse
	var VirtualAuthenticatorAssertionResponse = function () {
		return (class extends (class Dummy { }) {
			constructor(obj) {
				// Call dummy parent
				super(obj);
				// Save info
				this.clientDataJSON = obj.clientDataJSON;
				this.authenticatorData = obj.authenticatorData;
				this.signature = obj.signature;
				this.userHandle = obj.userHandle;

				// Patch object ancestors to be instance of AuthenticatorAssertionResponse
				if (obj.patch !== false)
					this['__proto__']['__proto__'] = window.AuthenticatorAssertionResponse.prototype;
			}

			// Expose that this is virtual
			isVirtual() {
				return true;
			}
			get [Symbol.toStringTag]() {
				return 'AuthenticatorAssertionResponse';
			}
		});
	};

	// Virtual AuthenticatorAttestationResponse
	// Based on: https://developer.mozilla.org/en-US/docs/Web/API/AuthenticatorAttestationResponse
	var VirtualAuthenticatorAttestationResponse = function () {
		return (class extends (class Dummy { }) {
			constructor(obj) {
				// Call dummy parent
				super(obj);
				// Save info
				this.clientDataJSON = obj.clientDataJSON;
				this.attestationObject = obj.attestationObject;

				// Patch object ancestors to be instance of AuthenticatorAttestationResponse
				if (obj.patch !== false)
					this['__proto__']['__proto__'] = window.AuthenticatorAttestationResponse.prototype;
			}

			// Expose that this is virtual
			isVirtual() {
				return true;
			}
			get [Symbol.toStringTag]() {
				return 'AuthenticatorAttestationResponse';
			}
		});
	};

	// Virtual PublicKeyCredential
	// Based on: https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential
	var VirtualPublicKeyCredential = function () {
		let priv = Symbol('private');

		return (class extends (class Dummy { }) {
			constructor(obj) {
				// Call dummy parent
				super();
				// Save credentials info
				this.type = 'public-key';
				this.id = obj.id;
				this.rawId = obj.rawId;
				this.response =
					obj.response && obj.response.authenticatorData ? new (VirtualAuthenticatorAssertionResponse())(obj.response) :
						obj.response && obj.response.attestationObject ? new (VirtualAuthenticatorAttestationResponse())(obj.response) :
							null;
				// Save extensions
				this[priv] = {};
				this[priv].extensions = typeof obj.getClientExtensionResults == 'function' ? obj.getClientExtensionResults() : obj.getClientExtensionResults || {};

				// Patch object ancestors to be instance of PublicKeyCredential
				if (obj.patch !== false)
					this['__proto__']['__proto__'] = window.PublicKeyCredential.prototype;
			}

			// Extensions not yet implemented
			getClientExtensionResults() {
				return this[priv].extensions;
			}
			// Expose that this is virtual
			isVirtual() {
				return true;
			}
			get [Symbol.toStringTag]() {
				return 'PublicKeyCredential';
			}
		});
	};

	AuthnDevice.VirtualClasses = {
		VirtualAuthenticatorAssertionResponse: VirtualAuthenticatorAssertionResponse,
		VirtualAuthenticatorAttestationResponse: VirtualAuthenticatorAttestationResponse,
		VirtualPublicKeyCredential: VirtualPublicKeyCredential
	};
	AuthnDevice.tools = {
		Algorithms: Algorithms,
		ans1: ans1
	};

	return AuthnDevice;
})(window.location.href);

window.VirtualAuthn = window.VirtualAuthn || ((credentials, AuthnDevice) => {
	let VirtualAuthn = {
		name: 'VirtualAuthn',

		init: function () {
			this.virtual = false;
			this.device = new AuthnDevice();
			this.device.handleStorage = (data = false) => {
				if (data) {
					window.localStorage.setItem(this.name + '-storage', JSON.stringify(data));
				}
				else {
					return JSON.parse(window.localStorage.getItem(this.name + '-storage') || '[]');
				}
			}

			// If authenticator should ask for master key
			let ask4key = window.localStorage.getItem(this.name + '-always-ask-for-masterkey');
			if (ask4key && ask4key == 'yes') {
				this.device.alwaysAskMasterKey(true);
			}
			// Else use custom key or load default
			else {
				// Load MasterKey if it is changed
				let masterkey = window.localStorage.getItem(this.name + '-masterkey');
				//console.log('masterkey', masterkey);
				if (masterkey) this.device.setMasterKey(masterkey);
				//this.device.clearMasterKey();
			}

			this.restore_session();
			this.override_api();
			this.init_interface();
		},

		restore_session: function () {
			// Get status
			let status = window.localStorage.getItem(this.name + '-status');
			if (!status) status = 'disabled';
			// Apply
			if (status === 'enabled') this.goVirtual();
			else this.goPhysical();
		},

		override_api: function () {
			// Clone functions
			this.original_create = credentials.create;
			//credentials.original_create = credentials.create;
			this.original_get = credentials.get;
			//credentials.original_get = credentials.get;

			// Override functions
			credentials.create = function () {
				return (VirtualAuthn.virtual ? VirtualAuthn.virtual_create : VirtualAuthn.original_create).apply(this, arguments);
			}
			credentials.get = function () {
				return (VirtualAuthn.virtual ? VirtualAuthn.virtual_get : VirtualAuthn.original_get).apply(this, arguments);
			}
		},

		init_interface: function () {
			// Check for toggle interface
			this.checkbox = document.getElementById('virtual-authenticator-checkbox');
			// If such a UI exists
			if (this.checkbox) {
				// Update UI state
				this.checkbox.checked = this.virtual ? true : false;
				// Detect interaction
				this.checkbox.addEventListener('change', () => {
					if (this.checkbox.checked) {
						this.goVirtual();
					} else {
						this.goPhysical();
					}
				})
			}
		},

		virtual_create: function () {
			return VirtualAuthn.device.create.apply(VirtualAuthn.device, arguments);
		},
		virtual_get: function () {
			return VirtualAuthn.device.get.apply(VirtualAuthn.device, arguments);
		},

		setUrl: function (url) {
			this.device.setLocalUrl(url);
		},

		goVirtual: function () {
			this.virtual = true;
			window.localStorage.setItem(this.name + '-status', 'enabled');
			if (this.checkbox) this.checkbox.checked = true;
		},
		goPhysical: function () {
			this.virtual = false;
			window.localStorage.setItem(this.name + '-status', 'disabled');
			if (this.checkbox) this.checkbox.checked = false;
		},

		isVirtual: function () {
			return this.virtual ? true : false;
		},
		isPhysical: function () {
			return !this.virtual ? true : false;
		},

		doTesting: function (id, value) {
			return this.device.doTesting(id, value);
		}
	}
	VirtualAuthn.init();
	return VirtualAuthn;
})(window.navigator.credentials, window.AuthnDevice);
