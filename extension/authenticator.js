/*
 *  WebAuthnLinux Extension Authenticator Logic
 *
 * Original: Grammatopoulos Athanasios Vasileios (GramThanos)
 * Modifications by Samveen
 */
const BUILD_VERSION = chrome.runtime.getManifest().version;
console.log(`[Auth] Loaded WebAuthnLinux. Version: ${BUILD_VERSION}`);

// Polyfill
window.authnTools = window.authnTools || {};

// Windows opened at the same time must not each create their own salt and CA key
const initAuthenticator = () => navigator.locks.request('extension_identity', setupAuthenticator);

const setupAuthenticator = async () => {
    const authenticator = new window.AuthnDevice();
    // Override storage handler to use chrome.storage.local
    authenticator.handleStorage = async function (data = null) {
        if (data !== null) {
            // Save mode - return a promise or handle async
            await chrome.storage.local.set({ 'system_credentials': data });
            return data;
        } else {
            // Always read fresh: other windows and the manager change it too
            const result = await chrome.storage.local.get('system_credentials');
            return result.system_credentials || [];
        }
    };
    const result = await chrome.storage.local.get(['system_credentials', 'option@debugLogging', 'extension_salt', 'extension_ca_key', 'option@autoStart', 'option@closeDelay']);

    // Manage extension salt
    if (result.extension_salt) {
        authenticator.masterkeysalt = window.authnTools.base64urlToUint8Array(result.extension_salt);
        console.log('[Auth] Loaded unique extension identity.');
    } else {
        console.log('[Auth] Generating new unique extension salt...');
        const salt = window.crypto.getRandomValues(new Uint8Array(16));
        authenticator.masterkeysalt = salt;
        await new Promise(r => chrome.storage.local.set({ 'extension_salt': window.authnTools.uint8ArrayToBase64url(salt) }, r));
    }

    // Manage extension CA key
    if (result.extension_ca_key) {
        authenticator.setCaPrivateKey(JSON.parse(result.extension_ca_key));
    } else {
        // Generate a new P-256 key for attestation
        console.log('[Auth] Generating unique CA key for this installation...');
        const keyPair = await window.crypto.subtle.generateKey(
            { name: 'ECDSA', namedCurve: 'P-256' },
            true,
            ['sign']
        );
        const jwk = await window.crypto.subtle.exportKey('jwk', keyPair.privateKey);
        authenticator.setCaPrivateKey(jwk);
        await new Promise(r => chrome.storage.local.set({ 'extension_ca_key': JSON.stringify(jwk) }, r));
    }

    // Set legacy salt fallback (The original bridge used 16 zeros by default in authenticator.js override)
    const legacySalt = new Uint8Array(16);
    // Legacy: authenticator.js:175 used new Uint8Array(16)
    authenticator.legacyMasterkeySalt = legacySalt.buffer;
    console.log('[Auth] Legacy salt fallback initialized (16 zeros).');

    // authenticator.storage = result.system_credentials || [];
    if (result.system_credentials) authenticator.storage = result.system_credentials;
    authenticator.debugLogging = result['option@debugLogging'] === true;
    authenticator.autoStart = result['option@autoStart'] === true;
    authenticator.closeDelay = result['option@closeDelay'] ?? OPTION_DEFAULTS['option@closeDelay'];
    return authenticator;
};

const debugLog = (message, ...args) => {
    if (deviceInstance && deviceInstance.debugLogging) {
        console.log(message, ...args);
    }
};

// Long origins are scrolled to the end: the registrable domain is what matters
const scrollOriginToEnd = () => {
    const originLine = document.getElementById('origin');
    if (!originLine) return;

    originLine.scrollTop = originLine.scrollHeight;
    // Reachable by keyboard only if there is something to scroll
    if (originLine.scrollHeight > originLine.clientHeight) originLine.tabIndex = 0;
    else originLine.removeAttribute('tabindex');
};
window.addEventListener('resize', scrollOriginToEnd);

// NATIVE MESSAGING INTEGRATION
// Instead of navigator.credentials, we talk to the native python host
const getMasterKeyFromNativeHost = async () => {
    const statusDiv = document.getElementById('status');
    // statusDiv.textContent = "Connecting to System Fingerprint Service...";
    statusDiv.textContent = "Waiting for fingerprint...";
    console.log('[Auth] Connecting to Fingerprint Service: io.github.samveen.webauthnlinux');

    return new Promise((resolve, reject) => {
        try {
            // "webauthnlinux@samveen.github.io" must be allowed in the host manifest
            // Host name defined in install.sh is "io.github.samveen.webauthnlinux"
            const hostName = "io.github.samveen.webauthnlinux";

            // Send unlock command
            chrome.runtime.sendNativeMessage(hostName, { type: "unlock" }, (response) => {

                if (chrome.runtime.lastError) {
                    console.error('[Auth] Native Message Error:', chrome.runtime.lastError);
                    reject(new Error("Native Host Communication Failed: " + chrome.runtime.lastError.message));
                    return;
                }

                // Never log the response itself: it contains the master key
                debugLog('[Auth] Native Response status:', response?.status);

                if (response && response.status === "success" && response.key) {
                    statusDiv.textContent = "Fingerprint Verified (Native).";
                    resolve("NativeSecure-" + response.key);
                } else {
                    const msg = response ? response.message : "Unknown Error";
                    reject(new Error("Fingerprint Failed: " + msg));
                }
            });

        } catch (e) {
            reject(e);
        }
    });
};

let deviceInstance = null;

// Browsers refuse public suffixes as RP ID. The complete Public Suffix List is
// bundled in js/public-suffixes.js; a wildcard rule matches exactly one label.
const withoutTrailingDot = (host) => host.replace(/\.$/, '');

const isPublicSuffix = (name) => {
    // A trailing dot stays part of the RP ID, as in browsers, but not of the lookup
    const host = withoutTrailingDot(name);
    if (PUBLIC_SUFFIX_EXCEPTIONS.has(host)) return false;
    if (PUBLIC_SUFFIX_RULES.has(host)) return true;

    const firstDot = host.indexOf('.');
    return firstDot > 0 && PUBLIC_SUFFIX_RULES.has('*' + host.slice(firstDot));
};

// Parses the page's options and makes sure it only asks for credentials of its own
// host or of a parent domain of it. request.url is set by the background script.
const parseRequest = (request) => {
    const isCreate = request.type === 'create' || request.authn === 'create';

    let opts = request.options;
    // Parse if string to ensure we check structure of object, not string properties
    if (typeof opts === 'string') opts = JSON.parse(opts);
    if (!opts.publicKey) opts = { publicKey: opts };

    // Validate the deserialized object, which is exactly what the authenticator gets
    const options = window.authnTools.unserialize(JSON.stringify(opts));

    const { protocol, hostname, host } = new URL(request.url);
    const isLoopback = ['localhost', '127.0.0.1', '[::1]'].includes(withoutTrailingDot(hostname))
        || withoutTrailingDot(hostname).endsWith('.localhost');
    if (protocol !== 'https:' && !(protocol === 'http:' && isLoopback)) {
        throw new Error('WebAuthn needs a secure (https) page');
    }

    const rp = isCreate ? options.publicKey.rp : options.publicKey;
    const field = isCreate ? 'id' : 'rpId';
    const rpId = rp[field] ?? hostname;
    const isAllowed = typeof rpId === 'string'
        && new URL('https://' + rpId).hostname === rpId
        && (rpId === hostname
            || (withoutTrailingDot(rpId).includes('.') && !isPublicSuffix(rpId) && hostname.endsWith('.' + rpId)));
    if (!isAllowed) {
        throw new Error(`${host} may not use credentials of ${rpId}`);
    }
    rp[field] = rpId;

    return { isCreate, options, host };
};

// Entries saved by older versions only have the user handle, often a readable name
const accountName = (entry) => {
    if (entry.label || entry.userName) return entry.label || entry.userName;
    const handle = entry.userHandle
        ? new TextDecoder().decode(window.authnTools.base64urlToUint8Array(entry.userHandle))
        : '';
    return /^[\x20-\x7E]+$/.test(handle) ? handle : `Account ${entry.keyid.slice(0, 8)}`;
};

// Shows one button per account and resolves with the chosen entry
const chooseCredential = (entries) => new Promise(resolve => {
    const list = document.getElementById('accounts');
    document.getElementById('status').textContent = "Choose an account";
    for (const entry of entries) {
        const button = document.createElement('button');
        button.className = 'btn';
        const name = document.createElement('span');
        name.className = 'account-name';
        name.textContent = accountName(entry);
        const date = document.createElement('span');
        date.className = 'account-date';
        date.textContent = entry.created ? new Date(entry.created).toLocaleString() : '';
        button.append(name, ' ', date);
        button.addEventListener('click', () => {
            list.replaceChildren();
            resolve(entry);
        });
        list.appendChild(button);
    }
});

const handleMessage = async (request, sender, sendResponse) => {

    let parsed;
    try {
        parsed = parseRequest(request);
    } catch (e) {
        console.error('[Auth] Rejected request:', e);
        const status = document.getElementById('status');
        status.textContent = `Error: ${e.message}`;
        status.classList.add('error');
        chrome.runtime.sendMessage({ requestKey, id: request.id, status: 'error', errorName: 'SecurityError', error: e.message });
        return;
    }
    const originLine = document.getElementById('origin');
    originLine.textContent = parsed.host;
    // Long names get a smaller font. They are never shortened: the end tells who it is
    originLine.classList.toggle('long', parsed.host.length > 24);
    originLine.title = parsed.host;
    requestAnimationFrame(scrollOriginToEnd);

    // Let the browser handle it instead, e.g. with a security key or phone
    const useBrowser = () => chrome.runtime.sendMessage(
        { requestKey, id: request.id, status: 'completed', fallback: true },
        () => window.close()
    );
    const fallbackBtn = document.getElementById('fallback-btn');
    fallbackBtn.style.display = "inline-block";
    fallbackBtn.addEventListener('click', useBrowser);

    const processRequest = async () => {
        // ... (unchanged logic for WebAuthn processing) ...
        try {
            let result;
            if (parsed.isCreate) {
                debugLog('[Auth] Create Options:', parsed.options);
                result = await deviceInstance.create(parsed.options, request.url);

            } else {
                debugLog('[Auth] Get Options:', parsed.options);
                result = await deviceInstance.get(parsed.options, request.url);
            }

            if (result) {
                const responsePayload = {
                    id: result.id,
                    // Use serialize to ensure ArrayBuffers are preserved for the client script
                    rawId: JSON.parse(window.authnTools.serialize(result.rawId)),
                    response: { clientDataJSON: JSON.parse(window.authnTools.serialize(result.response.clientDataJSON)) },
                    type: result.type,
                    getClientExtensionResults: result.getClientExtensionResults()
                };
                if (result.response.attestationObject) responsePayload.response.attestationObject = JSON.parse(window.authnTools.serialize(result.response.attestationObject));
                if (result.response.authenticatorData) responsePayload.response.authenticatorData = JSON.parse(window.authnTools.serialize(result.response.authenticatorData));
                if (result.response.signature) responsePayload.response.signature = JSON.parse(window.authnTools.serialize(result.response.signature));
                if (result.response.userHandle) responsePayload.response.userHandle = JSON.parse(window.authnTools.serialize(result.response.userHandle));
                if (result.response.publicKey) responsePayload.response.publicKey = JSON.parse(window.authnTools.serialize(result.response.publicKey));
                if (result.response.publicKeyAlgorithm) responsePayload.response.publicKeyAlgorithm = result.response.publicKeyAlgorithm;

                // Close as soon as the page has its answer, with a moment to see that it worked
                chrome.runtime.sendMessage({ requestKey, id: request.id, status: 'completed', credential: JSON.stringify(responsePayload) },
                    () => setTimeout(() => window.close(), deviceInstance.closeDelay));
                document.getElementById('status').textContent = "Operation Completed.";
            }
        } catch (e) {
            console.error(e);
            if (!parsed.isCreate && e.message === 'No authenticator found for the requested allowCredentials') {
                useBrowser();
                return;
            }
            statusDiv.textContent = `Error: ${e.message}`;
            statusDiv.classList.add('error');
            // Do not answer yet: the user may still choose a security key. The site
            // gets this error when the window is closed
            chrome.runtime.sendMessage({ requestKey, status: 'failed', error: e.message, errorName: e instanceof DOMException ? e.name : undefined });
        }
    };

    if (!deviceInstance) {
        deviceInstance = await initAuthenticator();
    }
    deviceInstance.chooseCredential = chooseCredential;

    const authenticate = async (console_message) => {
        console.log(console_message);
        newBtn.disabled = true;
        newBtn.style.pointerEvents = "none"
        newBtn.innerText = "Unlocking with Fingerprint..."
        try {
            const masterKey = await getMasterKeyFromNativeHost();

            console.log('[Auth] Keys obtained.');
            // deviceInstance.masterkeysalt is already set in initAuthenticator or from storage
            deviceInstance.setMasterKey(masterKey);
            newBtn.style.display = "none";
            statusDiv.textContent = "Processing...";

            await processRequest();

        } catch (e) {
            console.error('[Auth] Unlock process failed:', e);
            // Setup problems cannot be fixed by retrying, so show their cause
            const setupErrors = [
                [/Native Host Communication Failed|fprintd-verify not found/, e.message],
                [/NoEnrolledPrints|No fingers enrolled/, "No fingerprint enrolled - run fprintd-enroll"],
                [/NoSuchDevice|No devices available/, "No fingerprint reader found"],
                [/Failed to get Fprintd manager/, "The fprintd service is not available"]
            ];
            const setupError = setupErrors.find(([pattern]) => pattern.test(e.message));
            statusDiv.textContent = setupError ? setupError[1] : "Could not unlock - Please try again";
            newBtn.innerText = "Unlock with Fingerprint"
            newBtn.style.pointerEvents = ""
            newBtn.disabled = false;
            requestAnimationFrame(() => {
                newBtn.style.cursor = "default";

                requestAnimationFrame(() => {
                    newBtn.style.cursor = "pointer";
                });
            });
        }
    }

    const unlockBtn = document.getElementById('unlock-btn');
    const statusDiv = document.getElementById('status');

    statusDiv.textContent = "Authentication Required";
    unlockBtn.style.display = "inline-block";

    const newBtn = unlockBtn.cloneNode(true);
    unlockBtn.parentNode.replaceChild(newBtn, unlockBtn);

    if (deviceInstance.autoStart) {
        await authenticate('[Auth] Popup opened. Using Native Messaging.')
    }
    newBtn.addEventListener('click', async () => {
        await authenticate('[Auth] Unlock button clicked. Using Native Messaging.')
    });
};

// The background script holds the request this window was opened for
const requestKey = new URLSearchParams(window.location.search).get('request');

chrome.runtime.sendMessage({ type: 'authenticator_ready', requestKey }, (request) => {
    if (request) {
        handleMessage(request);
    } else {
        document.getElementById('status').textContent = "This request has expired - please try again on the website";
    }
});
