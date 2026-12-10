import { setTimeout as sleep } from 'node:timers/promises';

export function connectSepoliaRpc(url) {
    if (new URL(url).protocol !== 'https:') throw Error('Expected an HTTPS Sepolia RPC endpoint');
    return (method, params = []) => request(url, method, params);
}

async function request(url, method, params) {
    let lastError;
    for (let attempt = 0; attempt < 6; attempt++) {
        let res;
        try {
            res = await fetch(url, {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
                signal: AbortSignal.timeout(30_000),
            });
        } catch (e) {
            lastError = e;
        }
        if (res?.ok) {
            const a = await res.json();
            if (a.error) {
                const msg = String(a.error.message).slice(0, 320);
                if (!/too many requests|rate limit|temporarily unavailable/i.test(msg))
                    throw Error(method + ' ' + msg);
                lastError = Error(method + ' ' + msg);
            } else {
                if (!Object.hasOwn(a, 'result')) throw Error(method + ' returned no result');
                return a.result;
            }
        } else if (res) {
            lastError = Error(method + ' HTTP ' + res.status);
            if (![408, 425, 429, 500, 502, 503, 504].includes(res.status)) throw lastError;
        }
        const retrySeconds = Number(res?.headers.get('retry-after') || 0);
        await sleep(
            Math.max(Number.isFinite(retrySeconds) ? retrySeconds * 1000 : 0, 1000 * 2 ** attempt),
        );
    }
    throw lastError;
}
