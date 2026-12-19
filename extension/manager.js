/*
 * WebAuthnLinux Credential Manager
 *
 * Handles:
 *  - Display credentials
 *  - Delete credentials
 *  - Rename user handles
 */


const storage =
(typeof browser !== "undefined")
? browser.storage.local
: chrome.storage.local;


let credentials = [];

// Key IDs of the cards showing their full values
const expandedCards = new Set();


// One observer for all cards: re-rendering replaces the cards, so it is reset each time
const overflowObserver = new ResizeObserver(entries => {
    for (const { target: values } of entries) {
        const card = values.closest(".credential-card");
        const toggle = card?.querySelector(".show-full");
        if (!toggle) continue;

        toggle.hidden =
            !card.classList.contains("expanded") &&
            ![...values.querySelectorAll(".credential-value")]
                .some(v => v.scrollWidth > v.clientWidth);
    }
});



/*
 * Load credentials
 */

async function loadCredentials() {

    const result = await storage.get("system_credentials");

    credentials = result.system_credentials || [];

    credentials.forEach(credential => {

        if (!credential.label) {

            const handle =
            credential.userHandle ||
            credential.user_handle ||
            "";

            const decoded =
            decodeUserHandle(handle);


            // Only use as label if it looks like readable text
            if (credential.userName) {

                credential.label = credential.userName;

            }
            else if (handle && /^[\x20-\x7E]+$/.test(decoded)) {

                credential.label = decoded;

            }
            else {

                credential.label =
                credential.host || "Unnamed";

            }
        }

    });

    renderCredentials();

    // Keep the current search applied
    document.getElementById("searchBox")?.dispatchEvent(new Event("input"));
}


function refreshCredentials() {
    loadCredentials().catch(e => {
        console.error("Loading credentials failed:", e);

        const container = document.getElementById("credentialList");
        if (container) {
            container.innerHTML = '<div class="empty-message">Could not load credentials.</div>';
        }
    });
}

// Show passkeys registered or used while this page is open
(typeof browser !== "undefined" ? browser : chrome).storage.onChanged.addListener((changes, area) => {
    if (area === "local" && changes.system_credentials) refreshCredentials();
});


function base64urlToBytes(value) {
    return Uint8Array.from(
        atob(value.replace(/-/g, '+').replace(/_/g, '/')),
        c => c.charCodeAt(0)
    );
}

function decodeUserHandle(value) {
    if (!value) return "(none)";

    try {
        return new TextDecoder().decode(base64urlToBytes(value));

    } catch (e) {
        console.error("decodeUserHandle failed:", e);
        return value;
    }
}

// Some browsers do not fire "close" for a form with method="dialog", so the
// result is also taken from submit and cancel.
function askDialog(dialog, { onOpen, getValue, defaultOk = false }) {

    return new Promise(resolve => {

        let done = false;

        const finish = (value) => {

            if (done) return;

            done = true;

            dialog.removeEventListener(
                "submit",
                onSubmit
            );

            dialog.removeEventListener(
                "cancel",
                onCancel
            );

            dialog.removeEventListener(
                "close",
                onClose
            );

            dialog.removeEventListener(
                "keydown",
                onKeyDown
            );

            resolve(value);

        };

        const onSubmit = (event) => {

            event.preventDefault();

            const ok =
            event.submitter?.value === "ok";

            dialog.close(ok ? "ok" : "cancel");

            finish(getValue(ok));

        };

        const onCancel = (event) => {

            event.preventDefault();

            dialog.close("cancel");

            finish(getValue(false));

        };

        const onClose = () => {

            finish(getValue(dialog.returnValue === "ok"));

        };

        const onKeyDown = (event) => {

            // Enter in the rename input confirms; leave button activation alone
            if (!defaultOk || event.key !== "Enter" || event.isComposing) return;
            if (event.target instanceof HTMLButtonElement) return;

            event.preventDefault();

            dialog.close("ok");

            finish(getValue(true));

        };

        dialog.addEventListener(
            "submit",
            onSubmit
        );

        dialog.addEventListener(
            "cancel",
            onCancel
        );

        dialog.addEventListener(
            "close",
            onClose
        );

        dialog.addEventListener(
            "keydown",
            onKeyDown
        );

        // Escape leaves the value of the last time the dialog was closed
        dialog.returnValue = "";

        onOpen();
        dialog.showModal();

    });

}


function askForRename(oldName) {

    const dialog =
    document.getElementById("renameDialog");

    const input =
    document.getElementById("renameInput");

    return askDialog(dialog, {

        onOpen: () => {
            input.value = oldName;
        },

        getValue: (ok) => ok ? input.value : null,

        defaultOk: true

    });

}


function askForDelete(message) {

    const dialog =
    document.getElementById("deleteDialog");

    const text =
    document.getElementById("deleteMessage");

    return askDialog(dialog, {

        onOpen: () => {
            text.textContent = message;
        },

        getValue: (ok) => ok

    });

}

function displayUserHandle(value) {

    if (!value)
        return "(none)";

    try {
        const bytes = base64urlToBytes(value);
        const text = new TextDecoder().decode(bytes);


        if (/^[\x20-\x7E]+$/.test(text)) {
            return text;
        }


        return "(binary) " +
        Array.from(bytes.slice(0,16))
        .map(b => b.toString(16).padStart(2,"0"))
        .join("") +
        "...";

    } catch {
        return "(invalid)";
    }
}


/*
 * Render credential list
 */

function renderCredentials() {

    const container =
    document.getElementById("credentialList");


    // The cards are about to be replaced, so drop the old observations
    overflowObserver.disconnect();

    container.innerHTML = "";


    if (credentials.length === 0) {

        container.innerHTML =
        `
        <div class="empty-message">
        No credentials stored.
        </div>
        `;

        return;
    }



    credentials.forEach((credential, index) => {


        const card =
        document.createElement("div");


        card.className =
        "credential-card";



        const secondFactor = credential.discoverable === false;

        const row = (name, value) => `
        <div class="credential-row">
            <div class="credential-label">${name}</div>
            <div class="credential-value" title="${escapeHtml(value)}">${escapeHtml(value)}</div>
        </div>`;

        const valuesId = `credential-values-${index}`;
        const accountLabel = credential.label || credential.host || "credential";

        card.innerHTML =
        `
        <div class="card-head">
            <div>
                <div class="card-title">${escapeHtml(credential.label || "Unnamed")}</div>
                <div class="card-site">${escapeHtml(credential.host || "")}</div>
            </div>
            <div class="credential-actions">
                <button class="btn" data-action="rename">Rename</button>
                <button class="btn action-delete" data-action="delete">Delete</button>
            </div>
        </div>
        ${secondFactor ? `<div class="badge">Second-factor key, not a passkey. Deleting it breaks this login.</div>` : ""}
        <div class="credential-values" id="${valuesId}">
            ${row("User handle", displayUserHandle(credential.userHandle || credential.user_handle))}
            ${row("Credential ID", credential.keyid || "")}
            ${row("Created", formatDate(credential.created))}
            ${row("Last used", formatDate(credential.lastUsed))}
            ${row("Sign count", credential.signCount || 0)}
        </div>
        <button class="btn show-full" aria-expanded="false" aria-controls="${valuesId}" aria-label="Show full values for ${escapeHtml(accountLabel)}" hidden>Show full values</button>
        `;



        card.querySelector(
            '[data-action="rename"]'
        )
        .onclick = () => renameCredential(index);



        card.querySelector(
            '[data-action="delete"]'
        )
        .onclick = () => deleteCredential(index);



        container.appendChild(card);


        const toggle = card.querySelector(".show-full");

        const setExpanded = (expanded) => {
            card.classList.toggle("expanded", expanded);
            if (expanded) toggle.hidden = false;
            toggle.setAttribute("aria-expanded", String(expanded));
            toggle.textContent = expanded ? "Shorten values" : "Show full values";
            toggle.setAttribute(
                "aria-label",
                `${expanded ? "Shorten" : "Show full"} values for ${accountLabel}`
            );
        };

        toggle.onclick = () => {
            const expanded = !card.classList.contains("expanded");
            if (expanded) expandedCards.add(credential.keyid);
            else expandedCards.delete(credential.keyid);
            setExpanded(expanded);
        };

        if (expandedCards.has(credential.keyid)) setExpanded(true);

        // Depends on the window width, so the shared observer checks again on resize
        overflowObserver.observe(card.querySelector(".credential-values"));

    });

}



/*
 * Change one entry on the current list, never on the one loaded earlier
 */

function updateStoredCredentials(change) {

    const update = async () => {
        const result = await storage.get("system_credentials");
        const list = result.system_credentials || [];
        change(list);
        await storage.set({ system_credentials: list });
    };

    return navigator.locks
        ? navigator.locks.request("system_credentials", update)
        : update();

}


/*
 * Delete credential
 */

async function deleteCredential(index) {


    const credential =
    credentials[index];


    const confirmDelete =
    await askForDelete(
        "Delete credential for " +
        credential.host +
        "?" +
        (credential.discoverable === false
            ? " It is a second-factor key: that login will stop working."
            : "")
    );


    if (!confirmDelete)
        return;



    // The storage listener refreshes the list
    await updateStoredCredentials(list => {
        const i = list.findIndex(item => item.keyid === credential.keyid);
        if (i >= 0) list.splice(i, 1);
    });

}



/*
 * Rename Label
 */

async function renameCredential(index) {

    const credential =
    credentials[index];


    const oldName =
    credential.label || "";


    const newName =
    await askForRename(oldName);


    if (newName === null)
        return;


    if (!newName || newName.trim() === "") {
        alert("Label cannot be empty");
        return;
    }


    // The storage listener refreshes the list
    await updateStoredCredentials(list => {
        const entry = list.find(item => item.keyid === credential.keyid);
        if (entry) entry.label = newName.trim();
    });

}



/*
 * Date formatting
 */

function formatDate(value) {

    if (!value)
        return "Unknown";

    const date = new Date(value);

    if (Number.isNaN(date.getTime()))
        return String(value);


    try {

        return date.toLocaleString();

    }
    catch {

        return String(value);

    }

}



/*
 * Basic HTML protection
 */

function escapeHtml(value) {

    return String(value)
    .replaceAll("&","&amp;")
    .replaceAll("<","&lt;")
    .replaceAll(">","&gt;")
    .replaceAll('"',"&quot;")
    .replaceAll("'","&#039;");

}



/*
 * Search
 */

document
.getElementById("searchBox")
?.addEventListener(
    "input",
    function() {

        const text =
        this.value
        .toLowerCase();


        document
        .querySelectorAll(
            ".credential-card"
        )
        .forEach(card => {

            card.style.display =
            [...card.querySelectorAll(".card-title, .card-site, .badge, .credential-value")]
            .map(part => part.innerText)
            .join("\n")
            .toLowerCase()
            .includes(text)
            ? ""
            : "none";

        });

    }
);



document
.getElementById("refreshButton")
?.addEventListener("click", refreshCredentials);


/*
 * Start
 */

refreshCredentials();
