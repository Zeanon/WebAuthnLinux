/*
 * WebAuthnLinux (WebDevAuthn Derivative)
 * Script: WebAuthn Settings
 *
 * Original: GramThanos
 * Modifications by Samveen
 */

document.getElementById('version').textContent =
	chrome.runtime.getManifest().version;

let options = [
	'option@development',
	'option@autoStart',
	'option@debugLogging',
];

// Load items from addon storage
chrome.storage.local.get(options, function (items) {
	// For each option
	options.forEach(option => {

		let element = document.getElementById(option);

		if (element) {
			// Load default value
			const enabled = items[option] ?? OPTION_DEFAULTS[option];
			element.checked = enabled ? true : false;
		}
	});

	// Remove no animations class if it exists
	let noAnimationElements =
	document.getElementsByClassName('sliders-no-animations');

	if (noAnimationElements.length > 0) {
		setTimeout(() => {
			noAnimationElements[0].classList.remove('sliders-no-animations');
		}, 400);
	}
});

// For each option
options.forEach(option => {
	let element = document.getElementById(option);
	if (element) {
		// Add toggle listener
		element.addEventListener('change', function () {
			// Save option on/off
			let obj = {};
			obj[option] = this.checked;
			chrome.storage.local.set(obj, () => { });
			console.log(option, this.checked);
		}, false);
	}
});
// How long the authenticator window stays open
const closeDelay = document.getElementById('option@closeDelay');
chrome.storage.local.get('option@closeDelay', (items) => {
	closeDelay.value = String(items['option@closeDelay'] ?? OPTION_DEFAULTS['option@closeDelay']);
});
closeDelay.addEventListener('change', () => {
	chrome.storage.local.set({ 'option@closeDelay': Number(closeDelay.value) });
});

document.getElementById('manageCredentials').addEventListener('click', () => {
	chrome.tabs.create({
		url: chrome.runtime.getURL('manager.html')
	});
});
