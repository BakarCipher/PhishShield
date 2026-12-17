const express = require('express');
const path = require('path');
const app = express();
const PORT = process.env.PORT || 3000;

// Middleware to parse JSON bodies
app.use(express.json());

// Serve static files from the root directory
app.use(express.static(__dirname));

// Express route for main page
app.get('/', (req, res) => {
    res.sendFile(path.join(__dirname, 'index.html'));
});

// List of suspicious TLDs
const SUSPICIOUS_TLDS = new Set([
    'zip', 'mov', 'cc', 'tk', 'ml', 'ga', 'cf', 'gq', 'fit', 'top', 
    'xyz', 'loan', 'work', 'click', 'support', 'country', 'bid', 
    'gdn', 'download', 'racing', 'stream', 'win', 'party', 'faith'
]);

// List of URL shortener domains
const URL_SHORTENERS = new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'rebrand.ly', 'is.gd', 'buff.ly', 
    'ow.ly', 'goo.gl', 'shorte.st', 'tiny.cc', 'adf.ly', 'lnk.to'
]);

// Phishing keywords
const SUSPICIOUS_KEYWORDS = [
    'login', 'signin', 'verify', 'secure', 'update', 'banking', 'paypal', 
    'ebay', 'amazon', 'netflix', 'wallet', 'account', 'support', 'free', 
    'gift', 'bonus', 'claim', 'otp', 'recover', 'password', 'webscr', 
    'secure-login', 'verification', 'billing', 'refund', 'service'
];

// Helper to check if a hostname is an IP address
function isIPAddress(hostname) {
    // IPv4 check
    const ipv4Regex = /^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$/;
    if (ipv4Regex.test(hostname)) return true;
    
    // IPv6 check
    if (hostname.includes(':') && (hostname.includes('[') || hostname.match(/^[0-9a-fA-F:]+$/))) {
        return true;
    }
    return false;
}

// API endpoint for URL analysis
app.post('/api/analyze', (req, res) => {
    let { url: inputUrl } = req.body;

    if (!inputUrl) {
        return res.status(400).json({ error: 'URL is required' });
    }

    inputUrl = inputUrl.trim();

    // Check if the URL has a protocol, if not prepend https:// for analysis
    let hasProtocol = true;
    let targetUrl = inputUrl;
    if (!/^https?:\/\//i.test(inputUrl)) {
        hasProtocol = false;
        targetUrl = 'https://' + inputUrl;
    }

    let parsedUrl;
    try {
        parsedUrl = new URL(targetUrl);
    } catch (e) {
        return res.status(400).json({ error: 'Invalid URL structure' });
    }

    const hostname = parsedUrl.hostname.toLowerCase();
    const pathname = parsedUrl.pathname.toLowerCase();
    const search = parsedUrl.search.toLowerCase();
    
    let score = 0;
    const breakdown = [];
    const recommendations = [
        'Always check the browser\'s address bar to ensure you are on the actual, official domain.',
        'Enable Multi-Factor Authentication (MFA) on all your accounts to protect against stolen credentials.',
        'If this link was received in an unsolicited email or text message, do not click or enter credentials.'
    ];

    // 1. HTTPS Protocol Check
    if (parsedUrl.protocol === 'http:') {
        score += 20;
        breakdown.push({
            name: 'Unencrypted Protocol (HTTP)',
            status: 'danger',
            description: 'The URL uses HTTP instead of HTTPS. Communications are not encrypted, making data vulnerable to interception.',
            scoreImpact: 20
        });
        recommendations.push('Avoid entering sensitive data (passwords, payment cards) on HTTP websites.');
    } else {
        breakdown.push({
            name: 'Encrypted Protocol (HTTPS)',
            status: 'success',
            description: 'The URL uses HTTPS, which encrypts the connection. Note: Phishing sites can also use HTTPS, but lack of HTTPS is an immediate red flag.',
            scoreImpact: 0
        });
    }

    // 2. IP Address check
    if (isIPAddress(hostname)) {
        score += 30;
        breakdown.push({
            name: 'IP Address as Hostname',
            status: 'danger',
            description: 'The URL uses an IP address directly instead of a registered domain name (e.g. 192.168.x.x). Legitimate sites almost always use domain names.',
            scoreImpact: 30
        });
        recommendations.push('Treat any login page hosted on an IP address as highly dangerous and do not enter credentials.');
    } else {
        breakdown.push({
            name: 'Domain Name Used',
            status: 'success',
            description: 'The URL uses a registered domain name instead of a raw IP address.',
            scoreImpact: 0
        });
    }

    // 3. URL Shortener check
    let isShortened = false;
    for (const shortener of URL_SHORTENERS) {
        if (hostname === shortener || hostname.endsWith('.' + shortener)) {
            isShortened = true;
            break;
        }
    }

    if (isShortened) {
        score += 20;
        breakdown.push({
            name: 'URL Shortener Service',
            status: 'warning',
            description: 'This URL is shortened (e.g., bit.ly, tinyurl). Attackers use shorteners to mask the final destination.',
            scoreImpact: 20
        });
        recommendations.push('Use a URL expander service to preview the destination before visiting shortened links.');
    }

    // 4. Punycode check (IDN homograph attack)
    if (hostname.startsWith('xn--')) {
        score += 30;
        breakdown.push({
            name: 'Punycode Obfuscation',
            status: 'danger',
            description: 'Internationalized Domain Name (starts with "xn--") detected. This is a classic homograph attack method where letters look like normal characters but are in a different alphabet.',
            scoreImpact: 30
        });
        recommendations.push('Check the address bar closely for unusual characters. Avoid clicking Punycode URLs unless absolutely certain of the source.');
    }

    // 5. Redirection Character (@) Check
    const hasAtInAuthority = inputUrl.substring(0, inputUrl.indexOf('/') === -1 ? inputUrl.length : inputUrl.indexOf('/')).includes('@');
    if (hasAtInAuthority || parsedUrl.username || parsedUrl.password) {
        score += 35;
        breakdown.push({
            name: 'Redirection Character (@)',
            status: 'danger',
            description: 'The "@" symbol is used in the domain section. Browsers ignore everything before the "@" symbol, routing you to the domain after it.',
            scoreImpact: 35
        });
        recommendations.push('Never open links containing the "@" character in the domain authority block.');
    }

    // 6. Suspicious TLD check
    const parts = hostname.split('.');
    const tld = parts[parts.length - 1];
    if (SUSPICIOUS_TLDS.has(tld)) {
        score += 15;
        breakdown.push({
            name: 'Suspicious TLD',
            status: 'warning',
            description: `The URL uses the TLD '.${tld}', which is cheaply available and highly abused for spam and phishing.`,
            scoreImpact: 15
        });
    }

    // 7. Excessive subdomains check
    // We ignore 'www' and split. If we have more than 3 parts (e.g. login.secure.paypal.com has 4 parts)
    // we should be careful. We check for common double TLDs (co.uk, com.br)
    let subdomainCount = parts.length - 2; // base domain + TLD = 2 parts
    if (parts.length > 2) {
        const penTld = parts[parts.length - 2];
        // Standard double TLDs
        if (['co', 'com', 'org', 'net', 'gov', 'edu'].includes(penTld) && parts.length > 3) {
            subdomainCount = parts.length - 3;
        }
    }
    // Remove www if present
    if (parts[0] === 'www') {
        subdomainCount -= 1;
    }

    if (subdomainCount >= 3) {
        score += 15;
        breakdown.push({
            name: 'Excessive Subdomains',
            status: 'warning',
            description: `The URL contains ${subdomainCount} subdomains. Attackers stack subdomains to simulate legitimate sites (e.g., login.paypal.com.scam.com).`,
            scoreImpact: 15
        });
    }

    // 8. Hyphens/Underscores in Domain
    const hyphenCount = (hostname.match(/-|_/g) || []).length;
    if (hyphenCount >= 2) {
        score += 10;
        breakdown.push({
            name: 'Excessive Hyphens/Underscores',
            status: 'warning',
            description: 'The domain name contains multiple hyphens/underscores. Phishers use these to create look-alike domains (e.g., secure-update-account.com).',
            scoreImpact: 10
        });
    }

    // 9. Suspicious Keywords Check
    const foundKeywordsHost = [];
    const foundKeywordsPath = [];
    
    // We split the hostname by dots and look for keywords in the non-TLD segments
    const hostSegments = parts.slice(0, -1);
    SUSPICIOUS_KEYWORDS.forEach(kw => {
        hostSegments.forEach(seg => {
            if (seg.includes(kw) && !foundKeywordsHost.includes(kw)) {
                foundKeywordsHost.push(kw);
            }
        });
        if ((pathname.includes(kw) || search.includes(kw)) && !foundKeywordsPath.includes(kw)) {
            foundKeywordsPath.push(kw);
        }
    });

    if (foundKeywordsHost.length > 0) {
        const kwImpact = Math.min(foundKeywordsHost.length * 15, 30);
        score += kwImpact;
        breakdown.push({
            name: 'Keywords in Domain',
            status: 'warning',
            description: `Found suspicious security/brand keywords in the domain: ${foundKeywordsHost.join(', ')}. This suggests typosquatting or intent to impersonate.`,
            scoreImpact: kwImpact
        });
    }

    if (foundKeywordsPath.length > 0) {
        const kwPathImpact = Math.min(foundKeywordsPath.length * 5, 10);
        score += kwPathImpact;
        breakdown.push({
            name: 'Keywords in URL Path',
            status: 'info',
            description: `Found suspicious keywords in the path/query parameters: ${foundKeywordsPath.join(', ')}.`,
            scoreImpact: kwPathImpact
        });
    }

    // 10. Homograph/Leet-Speak Typosquatting
    // Check if the domain name has lookalike replacements
    // e.g. 'arnazon' (rn instead of m), 'paypa1' (1 instead of l), 'g00gle' (0 instead of o), 'fac3book' (3 instead of e)
    let leetDetect = false;
    const brandChecks = [
        { regex: /paypa1/i, replacement: 'paypal' },
        { regex: /arnazon/i, replacement: 'amazon' },
        { regex: /g00gle/i, replacement: 'google' },
        { regex: /fac3book/i, replacement: 'facebook' },
        { regex: /netflix-/i, replacement: 'netflix' },
        { regex: /rnicrosoft/i, replacement: 'microsoft' }
    ];

    const leetPatterns = [
        /\b[a-z0-9-]*[0][a-z0-9-]*\.[a-z]{2,}/i, // contains '0' in domain segment (not TLD)
        /\b[a-z0-9-]*[1][a-z0-9-]*\.[a-z]{2,}/i, // contains '1' in domain segment
        /\b[a-z0-9-]*rn[a-z0-9-]*\.[a-z]{2,}/i  // contains 'rn' (can spoof 'm')
    ];

    let matchedBrand = null;
    for (const b of brandChecks) {
        if (b.regex.test(hostname)) {
            matchedBrand = b.replacement;
            break;
        }
    }

    let isLeetSpelled = false;
    // Specific check for leet-speak spoofing on hostname segments
    hostSegments.forEach(seg => {
        // e.g. if segment is 'paypa1', it has a '1' where a letter should be.
        // Let's check for standard patterns
        if ((seg.includes('1') && !/^\d+$/.test(seg) && (seg.includes('l') || seg.includes('i') || seg.includes('p') || seg.includes('a'))) ||
            (seg.includes('0') && !/^\d+$/.test(seg) && (seg.includes('o') || seg.includes('g') || seg.includes('e'))) ||
            (seg.includes('rn') && !seg.includes('learning') && !seg.includes('morning') && !seg.includes('return') && !seg.includes('internet'))) {
            isLeetSpelled = true;
        }
    });

    if (matchedBrand) {
        score += 25;
        breakdown.push({
            name: 'Brand Impersonation Attempt',
            status: 'danger',
            description: `The URL appears to be mimicking a major brand (spoofing '${matchedBrand}'). This is a strong indicator of a phishing scam.`,
            scoreImpact: 25
        });
        recommendations.push(`Directly type '${matchedBrand}.com' into your browser rather than clicking this link.`);
    } else if (isLeetSpelled) {
        score += 15;
        breakdown.push({
            name: 'Leet-speak Typosquatting',
            status: 'warning',
            description: 'The domain contains character substitutions (like 1/l, 0/o, or rn/m) which look identical to real letters and are used to spoof trusted URLs.',
            scoreImpact: 15
        });
    }

    // 11. URL Length check
    if (inputUrl.length > 120) {
        score += 20;
        breakdown.push({
            name: 'Extreme URL Length',
            status: 'warning',
            description: `The URL length is ${inputUrl.length} characters. Extremely long URLs are typically used to obscure the true domain name.`,
            scoreImpact: 20
        });
    } else if (inputUrl.length > 75) {
        score += 10;
        breakdown.push({
            name: 'Long URL Length',
            status: 'info',
            description: `The URL is somewhat long (${inputUrl.length} characters), which can be used to hide the destination.`,
            scoreImpact: 10
        });
    }

    // Cap the score at 100
    score = Math.min(score, 100);

    // Classification
    let classification = 'safe';
    if (score > 70) {
        classification = 'danger';
    } else if (score > 30) {
        classification = 'suspicious';
    }

    // Ensure we have at least one success if score is 0
    if (breakdown.length === 0) {
        breakdown.push({
            name: 'Heuristic Scan Passed',
            status: 'success',
            description: 'No obvious phishing indicators or patterns were identified by the automated scanner.',
            scoreImpact: 0
        });
    }

    // Clean recommendations (remove duplicates)
    const uniqueRecs = Array.from(new Set(recommendations));

    res.json({
        url: inputUrl,
        score,
        classification,
        breakdown,
        recommendations: uniqueRecs
    });
});

// Start the server
app.listen(PORT, () => {
    console.log(`Phishing URL Detector running on http://localhost:${PORT}`);
});
