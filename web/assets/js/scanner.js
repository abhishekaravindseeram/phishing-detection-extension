/**
 * PhishGuard Web Scanner — standalone URL risk engine
 * Port of the extension's intent-aware analysis core (v2.0)
 */
(function () {
    'use strict';

    const BRANDS = [
        'paypal', 'venmo', 'cashapp', 'stripe', 'chase', 'bankofamerica', 'wellsfargo',
        'citi', 'capitalone', 'amex', 'americanexpress', 'discover', 'mastercard', 'visa',
        'coinbase', 'binbase', 'binance', 'revolut', 'wise', 'sbi', 'icici', 'hdfc',
        'paytm', 'phonepe', 'gpay', 'google', 'microsoft', 'apple', 'amazon', 'facebook',
        'meta', 'instagram', 'twitter', 'linkedin', 'github', 'dropbox', 'adobe', 'netflix',
        'spotify', 'slack', 'zoom', 'icloud', 'onedrive', 'tiktok', 'snapchat', 'pinterest',
        'reddit', 'whatsapp', 'telegram', 'discord', 'steam', 'epicgames', 'playstation',
        'xbox', 'nintendo', 'roblox', 'twitch', 'irs', 'ssa', 'usps', 'fbi', 'medicare',
        'ebay', 'walmart', 'target', 'bestbuy', 'etsy', 'shopify', 'aliexpress', 'flipkart',
        'dhl', 'fedex', 'ups', 'verizon', 't-mobile', 'jio'
    ];

    const SUSPICIOUS_TLDS = ['xyz', 'top', 'club', 'online', 'site', 'website', 'work', 'ru', 'cn', 'tk', 'ml', 'ga', 'cf', 'gq', 'info', 'biz', 'pw', 'cc', 'su', 'pro'];

    const ATTACK_PATTERNS = {
        AUTHORITY: {
            name: 'Authority Attack — impersonates trusted institutions',
            indicators: ['bank', 'gov', 'irs', 'fbi', 'police', 'security', 'admin', 'support', 'helpdesk', 'service', 'official', 'verified']
        },
        URGENCY: {
            name: 'Urgency Attack — artificial time pressure',
            indicators: ['urgent', 'immediately', 'now', 'today', 'hours', 'deadline', 'expires', 'limited', 'only', 'hurry', 'act', 'fast', 'quick']
        },
        FEAR: {
            name: 'Fear/Panic Attack — threats and alarming language',
            indicators: ['alert', 'warning', 'danger', 'suspended', 'locked', 'compromised', 'breach', 'hack', 'stolen', 'unauthorized', 'terminate', 'violation', 'penalty', 'legal', 'arrest', 'lawsuit']
        },
        GREED: {
            name: 'Greed Trap — unrealistic rewards',
            indicators: ['win', 'winner', 'prize', 'reward', 'gift', 'free', 'bonus', 'claim', 'offer', 'deal', 'discount', 'save', 'cash', 'money', 'million', 'bitcoin', 'crypto', 'investment', 'returns']
        }
    };

    const ACTION_WORDS = ['login', 'signin', 'sign-in', 'verify', 'confirm', 'update', 'reset', 'unlock', 'activate', 'validate', 'authorize', 'account', 'password', 'credential', 'recover', 'restore'];

    const SENSITIVE_PARAMS = ['password', 'passwd', 'pwd', 'secret', 'token', 'key', 'auth', 'cred', 'credential', 'pin', 'ssn', 'social', 'credit', 'cvv'];

    function parseURL(url) {
        try {
            const u = new URL(url.includes('://') ? url : 'https://' + url);
            const hostname = u.hostname;
            const parts = hostname.split('.');
            let subdomain = '', domain = '', tld = '';
            if (parts.length >= 3) {
                subdomain = parts.slice(0, -2).join('.');
                domain = parts[parts.length - 2];
                tld = parts[parts.length - 1];
            } else if (parts.length === 2) {
                domain = parts[0];
                tld = parts[1];
            } else {
                domain = hostname;
            }
            return {
                full: u.href, protocol: u.protocol.replace(':', ''), hostname,
                pathname: u.pathname, search: u.search, subdomain, domain, tld,
                pathParts: u.pathname.split('/').filter(Boolean)
            };
        } catch (e) {
            return null;
        }
    }

    function levenshtein(a, b) {
        const m = [];
        for (let i = 0; i <= b.length; i++) m[i] = [i];
        for (let j = 0; j <= a.length; j++) m[0][j] = j;
        for (let i = 1; i <= b.length; i++) {
            for (let j = 1; j <= a.length; j++) {
                m[i][j] = b.charAt(i - 1) === a.charAt(j - 1)
                    ? m[i - 1][j - 1]
                    : Math.min(m[i - 1][j - 1] + 1, m[i][j - 1] + 1, m[i - 1][j] + 1);
            }
        }
        return m[b.length][a.length];
    }

    function entropy(str) {
        if (!str) return 0;
        const freq = {};
        for (const c of str) freq[c] = (freq[c] || 0) + 1;
        let e = 0;
        for (const c in freq) {
            const p = freq[c] / str.length;
            e -= p * Math.log2(p);
        }
        return e;
    }

    function analyze(url) {
        const parsed = parseURL(url);
        if (!parsed) return { success: false, error: 'Invalid URL' };

        const lower = parsed.full.toLowerCase();
        const factors = [];
        let score = 0;

        // ---- structural checks ----
        const ipMatch = parsed.hostname.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})/);
        if (ipMatch) {
            const pts = ipMatch[1].split('.').map(Number);
            const priv = pts[0] === 10 || (pts[0] === 172 && pts[1] >= 16 && pts[1] <= 31) || (pts[0] === 192 && pts[1] === 168) || pts[0] === 127;
            const s = priv ? 15 : 25;
            score += s;
            factors.push({ name: 'IP Address Usage', detail: priv ? 'Private IP used as hostname' : 'Raw public IP used as hostname', score: s });
        }
        if (SUSPICIOUS_TLDS.includes(parsed.tld.toLowerCase())) {
            score += 12;
            factors.push({ name: 'Suspicious TLD', detail: `.${parsed.tld} is frequently abused`, score: 12 });
        }
        if (parsed.hostname.includes('xn--')) {
            score += 20;
            factors.push({ name: 'Punycode Domain', detail: 'Internationalized (punycode) hostname', score: 20 });
        }
        const subCount = parsed.hostname.split('.').length - 1;
        if (subCount > 3) {
            score += 10;
            factors.push({ name: 'Excessive Subdomains', detail: `${subCount} subdomain levels`, score: 10 });
        }
        if ((parsed.domain + '.' + parsed.tld).length > 30) {
            score += 8;
            factors.push({ name: 'Long Domain', detail: `${(parsed.domain + '.' + parsed.tld).length} characters`, score: 8 });
        }
        const enc = (parsed.full.match(/%[0-9A-Fa-f]{2}/g) || []).length;
        if (enc > 5) {
            score += 12;
            factors.push({ name: 'Heavy URL Encoding', detail: `${enc} encoded segments`, score: 12 });
        }
        if (parsed.protocol === 'http') {
            score += 10;
            factors.push({ name: 'Insecure HTTP', detail: 'No TLS encryption', score: 10 });
        }
        if (parsed.full.includes('@')) {
            score += 15;
            factors.push({ name: 'URL Credentials (@)', detail: 'URL contains @ — classic redirect trick', score: 15 });
        }
        if (SENSITIVE_PARAMS.some(p => parsed.search.toLowerCase().includes(p))) {
            score += 8;
            factors.push({ name: 'Sensitive Parameters', detail: 'Sensitive data visible in URL', score: 8 });
        }
        const domEntropy = entropy(parsed.domain);
        if (domEntropy > 3.6) {
            score += 10;
            factors.push({ name: 'Random-Looking Domain', detail: `Entropy ${domEntropy.toFixed(2)} — generated domain pattern`, score: 10 });
        }

        // ---- brand / typosquatting ----
        const words = [
            ...parsed.subdomain.split(/[-._]/),
            ...parsed.domain.split(/[-._]/),
            ...parsed.pathParts.flatMap(p => p.split(/[-._]/)),
            ...parsed.search.replace('?', '').split(/[&=]/).flatMap(p => p.split(/[-._]/))
        ].filter(w => w.length > 2);

        const exactBrands = [...new Set(words.map(w => w.toLowerCase()).filter(w => BRANDS.includes(w)))];
        const brandMatches = [];
        for (const word of words) {
            for (const brand of BRANDS) {
                if (word.toLowerCase() === brand) continue;
                const d = levenshtein(word.toLowerCase(), brand);
                if (d > 0 && d <= 2 && word.length > 3 && Math.abs(word.length - brand.length) <= 2) {
                    brandMatches.push({ word, brand, distance: d });
                }
            }
        }
        const uniqueMatches = brandMatches.filter((m, i, arr) =>
            arr.findIndex(x => x.brand === m.brand && x.word === m.word) === i).slice(0, 4);

        for (const m of uniqueMatches) {
            const s = m.distance === 1 ? 25 : 15;
            score += s;
            factors.push({ name: 'Typosquatting', detail: `"${m.word}" → "${m.brand}" (edit distance ${m.distance})`, score: s });
        }
        if (exactBrands.length) {
            const s = exactBrands.length * 6;
            score += s;
            factors.push({ name: 'Brand Keywords', detail: exactBrands.join(', '), score: s });
        }

        // ---- intent analysis ----
        const detected = { AUTHORITY: [], URGENCY: [], FEAR: [], GREED: [], ACTIONS: [] };
        for (const type in ATTACK_PATTERNS) {
            for (const kw of ATTACK_PATTERNS[type].indicators) {
                if (lower.includes(kw)) detected[type].push(kw);
            }
        }
        for (const w of ACTION_WORDS) if (lower.includes(w)) detected.ACTIONS.push(w);

        let intentScore = 0;
        intentScore += detected.FEAR.length * 10;
        intentScore += detected.AUTHORITY.length * 6;
        intentScore += detected.URGENCY.length * 8;
        intentScore += detected.GREED.length * 5;
        intentScore += detected.ACTIONS.length * 4;
        intentScore = Math.min(30, intentScore);
        score += intentScore;

        let attack = null;
        if (detected.FEAR.length) attack = { type: 'FEAR', name: ATTACK_PATTERNS.FEAR.name, evidence: detected.FEAR, confidence: Math.min(100, 30 + detected.FEAR.length * 10) };
        else if (detected.AUTHORITY.length && detected.ACTIONS.length) attack = { type: 'AUTHORITY', name: ATTACK_PATTERNS.AUTHORITY.name, evidence: detected.AUTHORITY, confidence: Math.min(100, 25 + detected.AUTHORITY.length * 8) };
        else if (detected.URGENCY.length) attack = { type: 'URGENCY', name: ATTACK_PATTERNS.URGENCY.name, evidence: detected.URGENCY, confidence: Math.min(100, 20 + detected.URGENCY.length * 8) };
        else if (detected.GREED.length) attack = { type: 'GREED', name: ATTACK_PATTERNS.GREED.name, evidence: detected.GREED, confidence: Math.min(100, 15 + detected.GREED.length * 8) };

        if (attack && intentScore > 0) {
            factors.push({ name: `${attack.type} Attack`, detail: attack.name, score: intentScore });
        }

        // ---- compound indicator escalation ----
        // Multiple independent signal families stacking is the strongest
        // phishing tell - escalate so blatant combos reach BLOCK.
        const families = [
            !!ipMatch, SUSPICIOUS_TLDS.includes(parsed.tld.toLowerCase()),
            parsed.protocol === 'http', parsed.full.includes('@'),
            uniqueMatches.length > 0, exactBrands.length > 0,
            intentScore >= 8, domEntropy > 3.6
        ].filter(Boolean).length;
        if (families >= 4) {
            score += 12;
            factors.push({ name: 'Compound Indicators', detail: `${families} independent attack signals combined`, score: 12 });
        }

        score = Math.max(0, Math.min(100, score));
        const level = score >= 70 ? 'BLOCK' : score >= 30 ? 'WARNING' : 'SAFE';

        return {
            success: true,
            parsed, riskScore: score, riskLevel: level,
            shouldBlock: level === 'BLOCK', shouldWarn: level === 'WARNING',
            factors: factors.sort((a, b) => b.score - a.score).slice(0, 8),
            primaryAttack: attack,
            exactBrands, brandMatches: uniqueMatches
        };
    }

    window.PhishGuardScanner = { analyze };
})();
