document.addEventListener('DOMContentLoaded', () => {
    // ==========================================================================
    // DOM ELEMENTS
    // ==========================================================================
    
    // Theme
    const themeToggleBtn = document.getElementById('theme-toggle');
    
    // Inputs & Forms
    const scanForm = document.getElementById('scan-form');
    const urlInput = document.getElementById('url-input');
    const clearBtn = document.getElementById('clear-btn');
    const scanBtn = document.getElementById('scan-btn');
    const resetAllBtn = document.getElementById('reset-all-btn');
    
    // States
    const welcomeCard = document.getElementById('results-welcome');
    const loadingCard = document.getElementById('results-loading');
    const displayCard = document.getElementById('results-display');
    const loadingUrlLabel = document.getElementById('loading-url');
    
    // Loading Steps
    const stepDns = document.getElementById('step-dns');
    const stepHeuristics = document.getElementById('step-heuristics');
    const stepTld = document.getElementById('step-tld');
    
    // Presets & History
    const presetBtns = document.querySelectorAll('.preset-btn');
    const historyList = document.getElementById('history-list');
    const clearHistoryBtn = document.getElementById('clear-history-btn');
    
    // Results Fields
    const riskScoreValue = document.getElementById('risk-score-value');
    const scoreRingProgress = document.getElementById('score-ring-progress');
    const riskBadge = document.getElementById('risk-badge');
    const riskBadgeText = document.getElementById('risk-badge-text');
    const scannedUrlText = document.getElementById('scanned-url-text');
    const breakdownList = document.getElementById('breakdown-list');
    const recommendationsList = document.getElementById('recommendations-list');
    const copyReportBtn = document.getElementById('copy-report-btn');
    const toastContainer = document.getElementById('toast-container');

    // ==========================================================================
    // GLOBAL STATE
    // ==========================================================================
    let currentReport = null;
    let scanHistory = JSON.parse(localStorage.getItem('phish_scan_history')) || [];

    // Initialize UI
    initTheme();
    renderHistory();
    toggleClearButtonVisibility();

    // ==========================================================================
    // THEME MANAGEMENT (DARK / LIGHT)
    // ==========================================================================
    function initTheme() {
        const savedTheme = localStorage.getItem('phish_theme') || 'dark';
        document.documentElement.setAttribute('data-theme', savedTheme);
        updateThemeToggleIcons(savedTheme);
    }

    function toggleTheme() {
        const currentTheme = document.documentElement.getAttribute('data-theme');
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
        
        document.documentElement.setAttribute('data-theme', newTheme);
        localStorage.setItem('phish_theme', newTheme);
        updateThemeToggleIcons(newTheme);
        showToast(`Theme switched to ${newTheme} mode`, 'success');
    }

    function updateThemeToggleIcons(theme) {
        // Lucide updates them via CSS but we re-trigger icons layout if needed.
        lucide.createIcons();
    }

    themeToggleBtn.addEventListener('click', toggleTheme);

    // ==========================================================================
    // INPUT HANDLERS
    // ==========================================================================
    urlInput.addEventListener('input', () => {
        toggleClearButtonVisibility();
    });

    clearBtn.addEventListener('click', () => {
        urlInput.value = '';
        urlInput.focus();
        toggleClearButtonVisibility();
    });

    function toggleClearButtonVisibility() {
        if (urlInput.value.length > 0) {
            clearBtn.style.display = 'flex';
        } else {
            clearBtn.style.display = 'none';
        }
    }

    resetAllBtn.addEventListener('click', () => {
        urlInput.value = '';
        toggleClearButtonVisibility();
        
        // Reset states
        welcomeCard.classList.add('active');
        loadingCard.classList.remove('active');
        displayCard.classList.remove('active');
        currentReport = null;
        
        showToast('Form and results reset', 'success');
    });

    // ==========================================================================
    // PRESET EVENTS
    // ==========================================================================
    presetBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            const url = btn.getAttribute('data-url');
            urlInput.value = url;
            toggleClearButtonVisibility();
            triggerScan(url);
        });
    });

    // ==========================================================================
    // TOAST NOTIFICATIONS
    // ==========================================================================
    function showToast(message, type = 'info') {
        const toast = document.createElement('div');
        toast.className = `toast ${type}`;
        
        let iconName = 'info';
        if (type === 'success') iconName = 'check-circle';
        if (type === 'warning') iconName = 'alert-triangle';
        if (type === 'error') iconName = 'alert-circle';

        toast.innerHTML = `
            <i data-lucide="${iconName}"></i>
            <span class="toast-message"></span>
        `;
        toast.querySelector('.toast-message').textContent = message;
        
        toastContainer.appendChild(toast);
        lucide.createIcons();

        // Slide out and remove
        setTimeout(() => {
            toast.style.opacity = '0';
            toast.style.transform = 'translateY(-20px)';
            setTimeout(() => {
                toastContainer.removeChild(toast);
            }, 300);
        }, 3500);
    }

    // ==========================================================================
    // URL VALIDATION
    // ==========================================================================
    function isValidUrl(string) {
        // Allows protocols (http, https) or raw domain strings (e.g. google.com, subdomain.test.net)
        // Checks basic pattern of domain name
        const pattern = new RegExp('^(https?:\\/\\/)?'+ // protocol
            '((([a-z\\d]([a-z\\d-]*[a-z\\d])*)\\.)+[a-z]{2,}|'+ // domain name
            '((\\d{1,3}\\.){3}\\d{1,3}))'+ // OR ip (v4) address
            '(\\:\\d+)?(\\/[-a-z\\d%_.~+]*)*'+ // port and path
            '(\\?[;&a-z\\d%_.~+=-]*)?'+ // query string
            '(\\#[-a-z\\d_]*)?$','i'); // fragment locator
        return !!pattern.test(string);
    }

    // ==========================================================================
    // SCAN OPERATION
    // ==========================================================================
    scanForm.addEventListener('submit', (e) => {
        e.preventDefault();
        const urlValue = urlInput.value.trim();
        
        if (!urlValue) {
            showToast('Please enter a URL to inspect', 'error');
            return;
        }

        if (!isValidUrl(urlValue)) {
            showToast('Invalid URL format. Please double-check the characters.', 'warning');
            return;
        }

        triggerScan(urlValue);
    });

    async function triggerScan(url) {
        // Toggle view states
        welcomeCard.classList.remove('active');
        displayCard.classList.remove('active');
        loadingCard.classList.add('active');
        
        loadingUrlLabel.textContent = `Inspecting: ${url}`;
        
        // Reset loading step indicators
        resetLoadingSteps();
        
        // Stagger visual progress steps
        const step1Timeout = setTimeout(() => activateStep(stepDns, stepHeuristics), 600);
        const step2Timeout = setTimeout(() => activateStep(stepHeuristics, stepTld), 1200);

        const startTime = Date.now();

        try {
            const response = await fetch('/api/analyze', {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json'
                },
                body: JSON.stringify({ url })
            });

            if (!response.ok) {
                const errorData = await response.json();
                throw new Error(errorData.error || 'Server scan failure');
            }

            const report = await response.json();
            
            // Calculate elapsed time to ensure transition doesn't look abrupt
            const elapsedTime = Date.now() - startTime;
            const remainingTime = Math.max(1800 - elapsedTime, 0);

            // Wait remaining time to let animation play out nicely
            setTimeout(() => {
                // Complete last loading bullets
                stepTld.classList.add('completed');
                
                setTimeout(() => {
                    displayResults(report);
                    addToHistory(report);
                }, 300);
            }, remainingTime);

        } catch (error) {
            clearTimeout(step1Timeout);
            clearTimeout(step2Timeout);
            
            loadingCard.classList.remove('active');
            welcomeCard.classList.add('active');
            
            showToast(`Scan failed: ${error.message}`, 'error');
        }
    }

    function resetLoadingSteps() {
        stepDns.className = 'loading-step active';
        stepHeuristics.className = 'loading-step';
        stepTld.className = 'loading-step';
    }

    function activateStep(completedStep, activeStep) {
        completedStep.classList.remove('active');
        completedStep.classList.add('completed');
        activeStep.classList.add('active');
    }

    // ==========================================================================
    // RENDER RESULTS
    // ==========================================================================
    function displayResults(report) {
        currentReport = report;
        
        // Transition cards
        loadingCard.classList.remove('active');
        displayCard.classList.add('active');
        
        // URL text
        scannedUrlText.textContent = report.url;
        scannedUrlText.setAttribute('title', report.url);
        
        // Animate score value counting up
        animateScore(report.score);
        
        // Update circular ring path
        updateScoreRing(report.score);

        // Update risk classification badge
        updateRiskBadge(report.classification);

        // Render Breakdown Checks
        renderBreakdownList(report.breakdown);

        // Render Recommendations
        renderRecommendations(report.recommendations);
        
        // Reinitialize icons in dynamically created elements
        lucide.createIcons();
        
        showToast('URL threat assessment complete!', 'success');
    }

    function animateScore(targetScore) {
        let currentVal = 0;
        riskScoreValue.textContent = currentVal;
        
        if (targetScore === 0) return;
        
        const duration = 1000; // 1s
        const steps = targetScore;
        const intervalTime = duration / steps;
        
        const counter = setInterval(() => {
            currentVal++;
            riskScoreValue.textContent = currentVal;
            if (currentVal >= targetScore) {
                clearInterval(counter);
            }
        }, intervalTime);
    }

    function updateScoreRing(score) {
        const circumference = 439.8; // 2 * Math.PI * 70
        const offset = circumference - (score / 100) * circumference;
        scoreRingProgress.style.strokeDashoffset = offset;
        
        // Determine stroke color
        let color = '#10b981'; // safe green
        if (score > 70) {
            color = '#ef4444'; // danger red
        } else if (score > 30) {
            color = '#fbbf24'; // warning yellow
        }
        
        scoreRingProgress.style.stroke = color;
    }

    function updateRiskBadge(classification) {
        // Reset classes
        riskBadge.className = 'risk-badge';
        
        if (classification === 'safe') {
            riskBadge.classList.add('safe');
            riskBadgeText.textContent = 'Safe';
        } else if (classification === 'suspicious') {
            riskBadge.classList.add('suspicious');
            riskBadgeText.textContent = 'Suspicious';
        } else {
            riskBadge.classList.add('danger');
            riskBadgeText.textContent = 'High Risk';
        }
    }

    function renderBreakdownList(checks) {
        breakdownList.innerHTML = '';
        
        // Sort checks: danger first, then warning, then success
        const order = { 'danger': 0, 'warning': 1, 'info': 2, 'success': 3 };
        const sortedChecks = [...checks].sort((a, b) => order[a.status] - order[b.status]);

        sortedChecks.forEach(check => {
            const item = document.createElement('div');
            item.className = 'breakdown-item';

            let iconName = 'check-circle';
            if (check.status === 'danger') iconName = 'shield-alert';
            if (check.status === 'warning') iconName = 'alert-triangle';
            if (check.status === 'info') iconName = 'help-circle';

            item.innerHTML = `
                <div class="breakdown-icon-wrapper">
                    <i data-lucide="${iconName}"></i>
                </div>
                <div class="breakdown-content">
                    <div class="breakdown-title-bar">
                        <span class="breakdown-title"></span>
                        <span class="breakdown-impact"></span>
                    </div>
                    <p class="breakdown-desc"></p>
                </div>
            `;
            const impact = item.querySelector('.breakdown-impact');
            if (Object.hasOwn(order, check.status)) {
                item.querySelector('.breakdown-icon-wrapper').classList.add(check.status);
                impact.classList.add(check.status);
            }
            item.querySelector('.breakdown-title').textContent = check.name;
            impact.textContent = check.scoreImpact > 0 ? `+${Number(check.scoreImpact)}` : 'Passed';
            item.querySelector('.breakdown-desc').textContent = check.description;
            breakdownList.appendChild(item);
        });
    }

    function renderRecommendations(recommendations) {
        recommendationsList.innerHTML = '';
        recommendations.forEach(rec => {
            const li = document.createElement('li');
            li.textContent = rec;
            recommendationsList.appendChild(li);
        });
    }

    // ==========================================================================
    // COPY TO CLIPBOARD
    // ==========================================================================
    copyReportBtn.addEventListener('click', () => {
        if (!currentReport) return;
        
        const timestamp = new Date().toLocaleString();
        const severity = currentReport.classification.toUpperCase();
        
        let reportText = `============================================\n`;
        reportText += `PHISHSHIELD URL THREAT REPORT\n`;
        reportText += `============================================\n`;
        reportText += `Scanned URL    : ${currentReport.url}\n`;
        reportText += `Assessment Time: ${timestamp}\n`;
        reportText += `Risk Score      : ${currentReport.score}/100\n`;
        reportText += `Classification  : ${severity}\n`;
        reportText += `--------------------------------------------\n\n`;
        
        reportText += `DETAILED BREAKDOWN:\n`;
        currentReport.breakdown.forEach(check => {
            const indicator = check.status === 'success' ? '[PASSED]' : '[FLAGGED]';
            reportText += `${indicator} ${check.name} (+${check.scoreImpact}):\n`;
            reportText += `  ${check.description}\n\n`;
        });
        
        reportText += `SECURITY RECOMMENDATIONS:\n`;
        currentReport.recommendations.forEach((rec, idx) => {
            reportText += `  ${idx + 1}. ${rec}\n`;
        });
        
        reportText += `\n--------------------------------------------\n`;
        reportText += `Report generated by Malik Abubakar Ali\n`;
        reportText += `www.bakarcipher.com\n`;
        reportText += `============================================`;

        navigator.clipboard.writeText(reportText)
            .then(() => {
                showToast('Report copied to clipboard!', 'success');
            })
            .catch(() => {
                showToast('Failed to copy report', 'error');
            });
    });

    // ==========================================================================
    // HISTORY SYSTEM
    // ==========================================================================
    function addToHistory(report) {
        // Exclude duplicate URL from consecutive scans
        if (scanHistory.length > 0 && scanHistory[0].url === report.url) {
            return;
        }

        // Remove older entry of same URL if it exists
        scanHistory = scanHistory.filter(item => item.url !== report.url);

        // Add to front
        scanHistory.unshift({
            url: report.url,
            score: report.score,
            classification: report.classification,
            timestamp: Date.now()
        });

        // Limit to 10
        if (scanHistory.length > 10) {
            scanHistory.pop();
        }

        // Save
        localStorage.setItem('phish_scan_history', JSON.stringify(scanHistory));
        renderHistory();
    }

    function renderHistory() {
        historyList.innerHTML = '';
        
        if (scanHistory.length === 0) {
            historyList.innerHTML = `
                <div class="empty-history">
                    <i data-lucide="history" class="muted-icon"></i>
                    <p>No recent scans found</p>
                </div>
            `;
            lucide.createIcons();
            return;
        }

        scanHistory.forEach(item => {
            const div = document.createElement('div');
            div.className = 'history-item';
            
            let badgeClass = 'safe';
            if (item.classification === 'danger') badgeClass = 'danger';
            else if (item.classification === 'suspicious') badgeClass = 'suspicious';
            
            const urlLabel = document.createElement('span');
            urlLabel.className = 'history-url';
            urlLabel.title = item.url;
            urlLabel.textContent = item.url;

            const badge = document.createElement('span');
            badge.className = `history-badge ${badgeClass}`;
            badge.textContent = `${item.score}%`;
            div.append(urlLabel, badge);
            
            div.addEventListener('click', () => {
                urlInput.value = item.url;
                toggleClearButtonVisibility();
                triggerScan(item.url);
            });
            
            historyList.appendChild(div);
        });
        
        lucide.createIcons();
    }

    clearHistoryBtn.addEventListener('click', () => {
        if (scanHistory.length === 0) return;
        
        if (confirm('Are you sure you want to clear your local scan history?')) {
            scanHistory = [];
            localStorage.removeItem('phish_scan_history');
            renderHistory();
            showToast('Scan history cleared', 'success');
        }
    });
});
