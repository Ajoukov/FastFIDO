const proxy = chrome.webAuthenticationProxy;
const host = 'com.fastfido.local';
const bitwardenOrigin = 'chrome-extension://nngceckbapebfimnlniiiahkandclblb';
const bitwardenRp = 'vault.bitwarden.com';
let active = null;
let modeChange = Promise.resolve();

// Diagnostics contain stages, booleans and fixed field names only.
// Never log the request, response, credentials or PRF output.
function diagnostic(stage, details) {
	if (details === undefined) console.info('FastFIDO:', stage);
	else console.info('FastFIDO:', stage, details);
}

function chromeError(error) {
	const message = typeof error?.message === 'string' ? error.message : '';
	const match = /field missing or invalid: (type|id|rawId|authenticatorAttachment|response|clientDataJSON|authenticatorData|signature|userHandle|clientExtensionResults|prf|largeBlob|credBlob|cmtgKey\.cmtgKey|cmtgKey\.signature)\b/.exec(message);
	if (match) return 'Invalid response field: ' + match[1];
	if (/invalid requestId/i.test(message)) return 'Invalid request ID';
	if (/not attached|not the active|not active/i.test(message)) return 'Proxy not active';
	return 'Chrome API error (details withheld)';
}

function supportedOrigin(override, rp) {
	if (!override || override.sameOriginWithAncestors !== true ||
		typeof override.origin !== 'string') return false;
	return override.origin.startsWith('https://') ||
		(override.origin === bitwardenOrigin && rp === bitwardenRp);
}

// Keep user preference across browser restarts; attachment itself is scoped to
// Chrome's current session. Do not detach after a completed assertion.
function closeJob(job) {
	if (!job || active !== job) return;
	active = null;
	job.finished = true;
	if (job.port) {
		try { job.port.disconnect(); } catch (_) {}
	}
}

async function detach() {
	closeJob(active);
	try { await proxy.detach(); } catch (_) {}
}

async function updateMode() {
	await chrome.alarms.clear('fastfido-expiry');
	await chrome.alarms.clear('fastfido-retry');
	const {enabled} = await chrome.storage.local.get({enabled: true});
	if (!enabled) {
		await detach();
		await chrome.action.setBadgeText({text: ''});
		await chrome.action.setTitle({title: 'FastFIDO off: click to enable'});
		return;
	}
	try {
		const ping = await chrome.runtime.sendNativeMessage(host, {kind: 'ping'});
		if (!ping?.ok) throw new Error('Backend not running');
		const error = await proxy.attach();
		if (error) throw new Error(error);
		await chrome.action.setBadgeBackgroundColor({color: '#297a45'});
		await chrome.action.setBadgeText({text: 'ON'});
		await chrome.action.setTitle({title: 'FastFIDO on: click to use normal WebAuthn'});
	} catch (_) {
		await detach();
		await chrome.action.setBadgeText({text: 'ERR'});
		await chrome.action.setTitle({title: 'FastFIDO unavailable; will retry automatically'});
		await chrome.alarms.create('fastfido-retry', {delayInMinutes: 0.5});
	}
}

function queueMode(toggle = false) {
	modeChange = modeChange.catch(() => {}).then(async () => {
		if (toggle) {
			const {enabled} = await chrome.storage.local.get({enabled: true});
			await chrome.storage.local.set({enabled: !enabled});
		}
		await updateMode();
	}).catch(() => { diagnostic('Mode change failed'); });
	return modeChange;
}

async function fail(id, create = false) {
	const details = {requestId: id, error: {name: 'NotAllowedError',
		message: create ? 'Turn FastFIDO off to register a passkey.'
			: 'FastFIDO could not authenticate. Turn it off and retry.'}};
	try {
		if (create) await proxy.completeCreateRequest(details);
		else await proxy.completeGetRequest(details);
	} catch (_) {}
}

chrome.action.onClicked.addListener(() => { void queueMode(true); });

proxy.onGetRequest.addListener(async request => {
	if (active) {
		await fail(request.requestId);
		return;
	}
	const job = {id: request.requestId, port: null, finished: false};
	active = job;
	try {
		if (!(await chrome.storage.local.get({enabled: true})).enabled || active !== job)
			throw new Error('Not enabled');
		const options = JSON.parse(request.requestDetailsJson);
		const override = options.extensions?.remoteDesktopClientOverride;
		diagnostic('get received', {prfRequested: !!options.extensions?.prf,
			hasOrigin: typeof override?.origin === 'string',
			sameOriginWithAncestors: override?.sameOriginWithAncestors === true,
			bitwardenOrigin: override?.origin === bitwardenOrigin,
			bitwardenRp: options.rpId === bitwardenRp});
		if (!supportedOrigin(override, options.rpId))
			throw new Error('Missing same-origin context');
		const port = chrome.runtime.connectNative(host);
		job.port = port;
		port.onMessage.addListener(async result => {
			if (active !== job || job.finished) return;
			job.finished = true;
			diagnostic('native response', {ok: result?.ok === true,
				hasResponse: !!result?.response,
				hasUserHandle: typeof result?.response?.response?.userHandle === 'string',
				prfFirstPresent: typeof result?.response?.clientExtensionResults?.prf?.results?.first === 'string',
				prfSecondPresent: typeof result?.response?.clientExtensionResults?.prf?.results?.second === 'string'});
			try {
				if (!result?.ok || !result.response) {
					await fail(job.id);
				} else {
					await proxy.completeGetRequest({requestId: job.id,
						responseJson: JSON.stringify(result.response)});
					diagnostic('Chrome accepted assertion');
				}
			} catch (error) {
				diagnostic('Chrome rejected assertion', chromeError(error));
				await fail(job.id);
			} finally {
				closeJob(job);
			}
		});
		port.onDisconnect.addListener(async () => {
			void chrome.runtime.lastError;
			if (active !== job || job.finished) return;
			diagnostic('Native port disconnected before response');
			job.finished = true;
			await fail(job.id);
			closeJob(job);
		});
		port.postMessage({kind: 'get', options});
		diagnostic('get forwarded to native host');
	} catch (error) {
		diagnostic('get setup failed', error?.message === 'Missing same-origin context'
			? 'Missing same-origin context' : error?.message === 'Not enabled'
			? 'Not enabled' : 'Setup error (details withheld)');
		if (active === job) {
			await fail(job.id);
			closeJob(job);
		}
	}
});

proxy.onCreateRequest.addListener(async request => {
	await fail(request.requestId, true);
});
proxy.onIsUvpaaRequest.addListener(async request => {
	try { await proxy.completeIsUvpaaRequest({requestId: request.requestId, isUvpaa: false}); } catch (_) {}
});
proxy.onRequestCanceled.addListener(id => {
	if (active?.id === id) {
		diagnostic('Chrome canceled active request');
		closeJob(active);
	}
});
proxy.onRemoteSessionStateChange.addListener(() => {});
chrome.alarms.onAlarm.addListener(alarm => {
	if (alarm.name === 'fastfido-retry') void queueMode();
});
chrome.runtime.onStartup.addListener(() => { void queueMode(); });
chrome.runtime.onInstalled.addListener(() => { void queueMode(); });
