/**
 * PhishGuard Web — app logic
 * Live stats + web scanner + threat feed backed by Supabase
 */
(function () {
    'use strict';

    const CFG = window.PHISHGUARD_WEB_CONFIG;
    const SB = CFG.SUPABASE_URL;
    const KEY = CFG.SUPABASE_ANON_KEY;

    const headers = {
        'apikey': KEY,
        'Authorization': 'Bearer ' + KEY,
        'Content-Type': 'application/json'
    };

    /* ---------------------------------------------------------------
       Supabase REST helpers
    --------------------------------------------------------------- */

    async function countScans(filter) {
        const url = `${SB}/rest/v1/scan_logs?select=id${filter || ''}`;
        const res = await fetch(url, {
            method: 'HEAD',
            headers: { ...headers, 'Prefer': 'count=exact' }
        });
        const cr = res.headers.get('content-range') || '*/0';
        return parseInt(cr.split('/')[1], 10) || 0;
    }

    async function fetchFeed(limit) {
        const url = `${SB}/rest/v1/scan_logs?select=url,hostname,risk_score,risk_level,created_at&order=created_at.desc&limit=${limit}`;
        const res = await fetch(url, { headers });
        if (!res.ok) return [];
        return res.json();
    }

    async function logScan(row) {
        try {
            await fetch(`${SB}/rest/v1/scan_logs`, {
                method: 'POST',
                headers: { ...headers, 'Prefer': 'return=minimal' },
                body: JSON.stringify(row)
            });
        } catch (e) { /* offline is fine */ }
    }

    /* ---------------------------------------------------------------
       Animated counters
    --------------------------------------------------------------- */

    function countUp(el, target, duration) {
        if (!el) return;
        const start = parseInt(el.textContent.replace(/\D/g, ''), 10) || 0;
        if (start === target) { el.textContent = format(target); return; }
        const t0 = performance.now();
        const step = (now) => {
            const p = Math.max(0, Math.min(1, (now - t0) / (duration || 1200)));
            const eased = 1 - Math.pow(1 - p, 3);
            el.textContent = format(Math.round(start + (target - start) * eased));
            if (p < 1) requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
    }

    function format(n) { return n.toLocaleString('en-US'); }

    async function loadStats() {
        try {
            const [total, blocked, warned, safe] = await Promise.all([
                countScans(''),
                countScans('&risk_level=eq.BLOCK'),
                countScans('&risk_level=eq.WARNING'),
                countScans('&risk_level=eq.SAFE')
            ]);
            countUp(document.getElementById('statTotal'), total);
            countUp(document.getElementById('statBlocked'), blocked);
            countUp(document.getElementById('statWarned'), warned);
            countUp(document.getElementById('statSafe'), safe);
        } catch (e) {
            console.warn('Stats unavailable', e);
        }
    }

    /* ---------------------------------------------------------------
       Live threat feed
    --------------------------------------------------------------- */

    function timeAgo(iso) {
        const s = Math.floor((Date.now() - new Date(iso).getTime()) / 1000);
        if (s < 60) return 'just now';
        if (s < 3600) return Math.floor(s / 60) + 'm ago';
        if (s < 86400) return Math.floor(s / 3600) + 'h ago';
        return Math.floor(s / 86400) + 'd ago';
    }

    async function loadFeed() {
        const body = document.getElementById('feedBody');
        if (!body) return;
        const rows = await fetchFeed(8);
        if (!rows.length) {
            body.innerHTML = '<div class="feed-loading">No scans yet — be the first! Run a scan above or install the extension.</div>';
            return;
        }
        body.innerHTML = rows.map((r, i) => `
            <div class="feed-row" style="animation: fadeSlideUp .45s ${i * 0.05}s cubic-bezier(.22,1,.36,1) both">
                <span class="feed-url" title="${escapeHtml(r.url)}">${escapeHtml(r.hostname || r.url)}</span>
                <span class="feed-verdict ${r.risk_level}">${r.risk_level}</span>
                <span class="feed-score">${r.risk_score}</span>
                <span class="feed-time">${timeAgo(r.created_at)}</span>
            </div>
        `).join('');
    }

    function escapeHtml(t) {
        return String(t == null ? '' : t).replace(/[&<>"']/g, c =>
            ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    }

    /* ---------------------------------------------------------------
       Web scanner
    --------------------------------------------------------------- */

    const COLORS = {
        SAFE: '#10b981',
        WARNING: '#f59e0b',
        BLOCK: '#f43f5e'
    };

    function runScan(url) {
        const engine = window.PhishGuardScanner;
        const result = engine.analyze(url);
        if (!result.success) {
            alert('Please enter a valid URL.');
            return;
        }

        const box = document.getElementById('scanResult');
        box.hidden = false;

        const score = result.riskScore;
        const level = result.riskLevel;
        const color = COLORS[level];

        // gauge
        const fill = document.getElementById('gaugeFill');
        const circumference = 2 * Math.PI * 52;
        fill.style.stroke = color;
        fill.style.filter = `drop-shadow(0 0 10px ${color}88)`;
        // reflow then animate
        fill.style.strokeDashoffset = circumference;
        void fill.getBoundingClientRect();
        fill.style.strokeDashoffset = circumference * (1 - score / 100);

        // score count-up
        const scoreEl = document.getElementById('gaugeScore');
        scoreEl.style.color = color;
        countUp(scoreEl, score, 900);

        // verdict
        const icon = level === 'BLOCK' ? '🚫' : level === 'WARNING' ? '⚠️' : '✅';
        document.getElementById('verdictIcon').textContent = icon;
        document.getElementById('verdictTitle').textContent =
            level === 'BLOCK' ? 'Phishing — Do NOT trust' :
            level === 'WARNING' ? 'Suspicious — Proceed carefully' : 'Looks safe';
        document.getElementById('verdictTitle').style.color = color;
        document.getElementById('verdictDesc').textContent =
            level === 'BLOCK' ? 'Strong phishing indicators detected. Never enter credentials here.'
            : level === 'WARNING' ? 'Some suspicious signals found. Verify the URL before acting.'
            : 'No significant phishing indicators detected in this URL.';
        document.getElementById('verdict').style.borderColor = color + '66';

        // factors
        const chips = document.getElementById('factorChips');
        if (!result.factors.length) {
            chips.innerHTML = '<div class="factor-chip"><span class="fname">No risk factors detected ✨</span></div>';
        } else {
            chips.innerHTML = result.factors.map((f, i) => `
                <div class="factor-chip" style="animation-delay:${i * 0.07}s">
                    <span>
                        <span class="fname">${escapeHtml(f.name)}</span><br>
                        <span class="fdetail">${escapeHtml(f.detail || '')}</span>
                    </span>
                    <span class="fscore">+${f.score}</span>
                </div>
            `).join('');
        }

        // attack banner
        const banner = document.getElementById('attackBanner');
        if (result.primaryAttack) {
            banner.hidden = false;
            document.getElementById('attackTitle').textContent = result.primaryAttack.name;
            document.getElementById('attackEvidence').textContent =
                'Keywords: ' + (result.primaryAttack.evidence || []).slice(0, 6).join(', ');
        } else {
            banner.hidden = true;
        }

        // sync to Supabase (same table the extension uses)
        logScan({
            url: result.parsed.full.slice(0, 2048),
            hostname: result.parsed.hostname,
            risk_score: score,
            risk_level: level,
            decision: level === 'BLOCK' ? 'BLOCK' : level === 'WARNING' ? 'WARN' : 'ALLOW',
            attack_type: result.primaryAttack ? result.primaryAttack.type : null,
            factors: result.factors,
            source: 'web-scanner'
        });

        // refresh stats + feed after a moment
        setTimeout(() => { loadStats(); loadFeed(); }, 1200);
    }

    /* ---------------------------------------------------------------
       Scroll reveals
    --------------------------------------------------------------- */

    function initReveals() {
        const io = new IntersectionObserver((entries) => {
            entries.forEach((e) => {
                if (e.isIntersecting) {
                    e.target.classList.add('visible');
                    io.unobserve(e.target);
                }
            });
        }, { threshold: 0.12 });
        document.querySelectorAll('.reveal').forEach((el) => io.observe(el));
    }

    /* ---------------------------------------------------------------
       Boot
    --------------------------------------------------------------- */

    document.addEventListener('DOMContentLoaded', () => {
        initReveals();
        loadStats();
        loadFeed();

        const form = document.getElementById('scanForm');
        const input = document.getElementById('scanInput');
        const btn = document.getElementById('scanBtn');

        form.addEventListener('submit', (e) => {
            e.preventDefault();
            const url = input.value.trim();
            if (!url) { input.focus(); return; }
            const label = btn.querySelector('.btn-label');
            label.textContent = 'Analyzing…';
            btn.disabled = true;
            // tiny delay so the animation is visible
            setTimeout(() => {
                runScan(url);
                label.textContent = 'Analyze URL';
                btn.disabled = false;
            }, 350);
        });

        // refresh feed/stats periodically
        setInterval(() => { loadStats(); loadFeed(); }, 30000);
    });
})();
