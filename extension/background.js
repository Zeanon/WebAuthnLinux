/*
 * WebAuthnLinux Background Script
 *
 * Original: Grammatopoulos Athanasios Vasileios (GramThanos)
 * Modifications by Samveen
 */
// Requests waiting for an authenticator window. Each has its own storage.session key,
// which survives the background being stopped while the user has not scanned yet
const storageKey = (requestKey) => "request:" + requestKey;

const saveRequest = (requestKey, pending) =>
    chrome.storage.session.set({ [storageKey(requestKey)]: pending });

const loadRequest = async (requestKey) =>
    (await chrome.storage.session.get(storageKey(requestKey)))[storageKey(requestKey)];

const removeRequest = (requestKey) =>
    chrome.storage.session.remove(storageKey(requestKey));

// Only the authenticator window opened for a request may read or answer it
const isAuthenticatorSender = (sender, requestKey) => {
    if (!requestKey || sender.id !== chrome.runtime.id) return false;
    try {
        // A content script has our id too, so the address has to be the window's
        return sender.url.startsWith(chrome.runtime.getURL("authenticator.html"))
            && new URL(sender.url).searchParams.get("request") === requestKey;
    } catch {
        return false;
    }
};

// A reply must come from the window that was opened for the request
const isRequestWindow = (pending, sender) =>
    pending.windowId === undefined
    || sender.tab?.windowId === undefined
    || pending.windowId === sender.tab.windowId;

const replyToPage = (pending, message) => {
    chrome.tabs.sendMessage(
        pending.tabId,
        { ...message, extensionResponse: true },
        { frameId: pending.frameId }
    )?.catch(e => console.warn("WebAuthnLinux: The requesting page is gone", e.message));
};

// Opening and aborting both read and then write the requests, so for one tab
// they run one after another, in the order the page asked for them
const tabQueues = new Map();

const inTabOrder = (tabId, task) => {
    const done = (tabQueues.get(tabId) ?? Promise.resolve())
        .then(task)
        .catch(e => console.error("WebAuthnLinux:", e));
    tabQueues.set(tabId, done);
    done.then(() => { if (tabQueues.get(tabId) === done) tabQueues.delete(tabId); });
};

const openAuthenticator = async (data, sender) => {
    const tabId = sender.tab.id;
    const stored = await chrome.storage.session.get(null);
    const [, previous] = Object.entries(stored)
        .find(([key, pending]) => key.startsWith("request:") && pending.tabId === tabId) || [];

    // Like the browser, allow one request per tab, so a page cannot pile up windows.
    // A window that only still shows an error makes way for the new request
    if (previous && !previous.failure) {
        replyToPage({ tabId, frameId: sender.frameId }, { id: data.id, status: 'error', errorName: 'NotAllowedError', error: 'A request is already pending' });
        return;
    }
    // The window may be gone already
    if (previous?.windowId !== undefined) await chrome.windows.remove(previous.windowId).catch(() => {});

    await openWindow(data, sender);
};

const openWindow = async (data, sender) => {
    const requestKey = crypto.randomUUID();
    // The origin that gets signed comes from the browser, never from the page.
    // Remember the tab and frame that asked, so the reply goes back there
    const pending = {
        data: { ...data, url: sender.url },
        tabId: sender.tab.id,
        frameId: sender.frameId
    };

    // A sandboxed frame has no origin of its own to sign for
    if (sender.origin === "null") {
        replyToPage(pending, { id: data.id, status: 'error', errorName: 'SecurityError', error: 'WebAuthn is not available in sandboxed frames' });
        return;
    }

    await saveRequest(requestKey, pending);

    let popup;
    try {
        popup = await chrome.windows.create({
            url: "authenticator.html?request=" + requestKey,
            type: "popup",
            width: 440,
            height: 290,
            focused: true
        });
        if (!popup) throw new Error('No window was created');
    } catch (e) {
        // Without a window nobody would ever answer, and the tab would stay blocked
        await removeRequest(requestKey);
        replyToPage(pending, { id: data.id, status: 'error', errorName: 'NotAllowedError', error: 'The authenticator window could not be opened' });
        throw e;
    }
    // The request may be finished already
    if (!await loadRequest(requestKey)) {
        chrome.windows.remove(popup.id).catch(() => {});
        return;
    }
    await saveRequest(requestKey, { ...pending, windowId: popup.id });
};

// The window shows an error but stays open: remember it for when it closes
const noteFailure = async ({ requestKey, error, errorName }, sender) => {
    const pending = await loadRequest(requestKey);
    if (pending && isRequestWindow(pending, sender)) {
        await saveRequest(requestKey, { ...pending, failure: { error, errorName } });
    }
};

// The page gave up on its request, or went away (no id). Only its own tab and frame can abort it
const abortRequest = async (id, sender) => {
    const stored = await chrome.storage.session.get(null);
    for (const [key, pending] of Object.entries(stored)) {
        if (!key.startsWith("request:") || (id !== undefined && pending.data.id !== id)
            || pending.tabId !== sender.tab.id || pending.frameId !== sender.frameId) continue;
        await chrome.storage.session.remove(key);
        // The window may be closing already
        if (pending.windowId !== undefined) chrome.windows.remove(pending.windowId).catch(() => {});
    }
};

const sendRequestToWindow = async (requestKey, sender, sendResponse) => {
    const pending = await loadRequest(requestKey);
    // Only until openWindow has stored it: a later asker must not take the request over
    if (pending && !isRequestWindow(pending, sender)) return sendResponse();
    if (pending && pending.windowId === undefined && sender.tab) {
        await saveRequest(requestKey, { ...pending, windowId: sender.tab.windowId });
    }
    sendResponse(pending?.data);
};

const finishRequest = async ({ requestKey, ...reply }, sender) => {
    const pending = await loadRequest(requestKey);
    if (!pending) {
        console.warn("WebAuthnLinux: No pending request for this response");
        return;
    }
    if (!isRequestWindow(pending, sender)) {
        console.warn("WebAuthnLinux: Response from the wrong window");
        return;
    }
    await removeRequest(requestKey);
    replyToPage(pending, reply);
};

// Listen for messages from content scripts and authenticator windows
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

    // An authenticator window is open and asks for its request
    if (message.type === 'authenticator_ready') {
        if (!isAuthenticatorSender(sender, message.requestKey)) return;
        sendRequestToWindow(message.requestKey, sender, sendResponse);
        return true; // async response
    }

    // Completion or failure reported by an authenticator window
    if (message.status === "completed" || message.status === "error") {
        if (!isAuthenticatorSender(sender, message.requestKey)) return;
        // Answer only once done: the window may close itself as soon as we do
        finishRequest(message, sender).then(() => sendResponse());
        return true;
    }

    if (message.status === "failed") {
        if (isAuthenticatorSender(sender, message.requestKey)) noteFailure(message, sender);
        return;
    }

    if (message.action === 'abort_authenticator' && sender.tab) {
        inTabOrder(sender.tab.id, () => abortRequest(message.id, sender));
        return;
    }

    // Message from the content script (requesting auth)
    if (message.action === 'trigger_authenticator' && sender.tab) {
        inTabOrder(sender.tab.id, () => openAuthenticator(message.data, sender));
        sendResponse({ started: true });
    }
});

// Closing the authenticator window cancels its request
chrome.windows.onRemoved.addListener(async (windowId) => {
    const stored = await chrome.storage.session.get(null);
    for (const [key, pending] of Object.entries(stored)) {
        if (!key.startsWith("request:") || pending.windowId !== windowId) continue;
        await chrome.storage.session.remove(key);
        const failure = pending.failure ?? { errorName: 'NotAllowedError', error: 'Authentication was cancelled' };
        replyToPage(pending, { id: pending.data.id, status: 'error', ...failure });
    }
});
