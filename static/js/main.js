/**
 * main.js - Client-Side Interactive Logic for SQL Injection Lab
 * 
 * Handles switching between Vulnerable and Secure modes on forms,
 * and updates the interactive live SQL Query Preview as the user types.
 */

document.addEventListener('DOMContentLoaded', () => {
    // Setup login page interactions if we are on the login page
    initLoginModule();

    // Setup dashboard search interactions if we are on the dashboard
    initSearchModule();
});

/**
 * Initializes the Login Form interactions and live query builder.
 */
function initLoginModule() {
    const loginForm = document.getElementById('loginForm');
    if (!loginForm) return;

    const usernameInput = document.getElementById('username');
    const passwordInput = document.getElementById('password');
    const modeInput = document.getElementById('loginModeInput');
    const submitBtn = document.getElementById('submitBtn');
    
    const tabVuln = document.getElementById('tabVulnerable');
    const tabSecure = document.getElementById('tabSecure');
    const queryDisplay = document.getElementById('sqlQueryDisplay');
    const badgeElement = document.getElementById('modeBadge');

    let currentMode = modeInput.value || 'vulnerable';

    // Highlight SQL keywords for better code presentation
    function formatSQL(sql, highlights = []) {
        let formatted = sql;
        // Basic keywords
        const keywords = ['SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'LIKE', 'UNION', 'INSERT', 'INTO', 'VALUES'];
        keywords.forEach(keyword => {
            const regex = new RegExp(`\\b${keyword}\\b`, 'g');
            formatted = formatted.replace(regex, `<span class="keyword">${keyword}</span>`);
        });
        return formatted;
    }

    // Update the live SQL query preview container based on current input and mode
    function updateSQLPreview() {
        const usernameVal = usernameInput.value;
        const passwordVal = passwordInput.value;

        if (currentMode === 'vulnerable') {
            // Vulnerable construction: direct string concatenation
            // Highlight the exact input string that is injected
            const userSpan = `<span class="vulnerable-input">${usernameVal || ''}</span>`;
            const passSpan = `<span class="vulnerable-input">${passwordVal || ''}</span>`;
            
            const rawSql = `SELECT * FROM users WHERE username = '${userSpan}' AND password = '${passSpan}';`;
            queryDisplay.innerHTML = formatSQL(rawSql);
        } else {
            // Secure construction: parameterized query using placeholders
            const rawSql = `SELECT * FROM users WHERE username = <span class="secure-placeholder">?</span> AND password = <span class="secure-placeholder">?</span>;

-- Parameter Bindings:
-- ? (1) = "${usernameVal.replace(/"/g, '\\"')}"
-- ? (2) = "${passwordVal.replace(/"/g, '\\"')}"`;
            queryDisplay.innerHTML = formatSQL(rawSql);
        }
    }

    // Toggle tab handler
    function setMode(mode) {
        currentMode = mode;
        modeInput.value = mode;

        if (mode === 'vulnerable') {
            tabVuln.classList.add('active');
            tabSecure.classList.remove('active');
            
            // Modify submit button styling to warn the user
            submitBtn.className = 'btn btn-vulnerable';
            submitBtn.textContent = 'Execute Vulnerable Login Query';
            
            // Update badge
            badgeElement.className = 'badge badge-vuln';
            badgeElement.textContent = 'Vulnerable Mode';
        } else {
            tabSecure.classList.add('active');
            tabVuln.classList.remove('active');
            
            // Modify submit button styling to represent secure state
            submitBtn.className = 'btn btn-secure';
            submitBtn.textContent = 'Execute Secure Login Query';
            
            // Update badge
            badgeElement.className = 'badge badge-secure';
            badgeElement.textContent = 'Secure Mode';
        }

        updateSQLPreview();
    }

    // Register events
    if (tabVuln && tabSecure) {
        tabVuln.addEventListener('click', () => setMode('vulnerable'));
        tabSecure.addEventListener('click', () => setMode('secure'));
    }

    usernameInput.addEventListener('input', updateSQLPreview);
    passwordInput.addEventListener('input', updateSQLPreview);

    // Initial load state
    setMode(currentMode);
}

/**
 * Initializes the Dashboard search interactive modules.
 */
function initSearchModule() {
    const searchForm = document.getElementById('searchForm');
    if (!searchForm) return;

    const queryInput = document.getElementById('searchQuery');
    const modeInput = document.getElementById('searchModeInput');
    const tabVuln = document.getElementById('tabSearchVulnerable');
    const tabSecure = document.getElementById('tabSearchSecure');
    const queryDisplay = document.getElementById('searchQueryDisplay');
    const submitBtn = document.getElementById('searchSubmitBtn');
    const badgeElement = document.getElementById('searchModeBadge');

    let currentMode = modeInput.value || 'vulnerable';

    function formatSQL(sql) {
        let formatted = sql;
        const keywords = ['SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'LIKE', 'UNION', 'INSERT', 'INTO', 'VALUES'];
        keywords.forEach(keyword => {
            const regex = new RegExp(`\\b${keyword}\\b`, 'g');
            formatted = formatted.replace(regex, `<span class="keyword">${keyword}</span>`);
        });
        return formatted;
    }

    function updateSQLPreview() {
        const queryVal = queryInput.value;

        if (currentMode === 'vulnerable') {
            // Vulnerable LIKE search constructed via string concatenation
            const querySpan = `<span class="vulnerable-input">${queryVal || ''}</span>`;
            const rawSql = `SELECT username, role, secret, avatar_url FROM users WHERE username LIKE '%${querySpan}%';`;
            queryDisplay.innerHTML = formatSQL(rawSql);
        } else {
            // Secure LIKE search using parameters
            const rawSql = `SELECT username, role, secret, avatar_url FROM users WHERE username LIKE <span class="secure-placeholder">?</span>;

-- Parameter Bindings:
-- ? (1) = "%${queryVal.replace(/"/g, '\\"')}%"`;
            queryDisplay.innerHTML = formatSQL(rawSql);
        }
    }

    function setMode(mode) {
        currentMode = mode;
        modeInput.value = mode;

        if (mode === 'vulnerable') {
            tabVuln.classList.add('active');
            tabSecure.classList.remove('active');
            submitBtn.className = 'btn btn-vulnerable';
            submitBtn.textContent = 'Run Vulnerable Search';
            badgeElement.className = 'badge badge-vuln';
            badgeElement.textContent = 'Vulnerable Mode';
        } else {
            tabSecure.classList.add('active');
            tabVuln.classList.remove('active');
            submitBtn.className = 'btn btn-secure';
            submitBtn.textContent = 'Run Secure Search';
            badgeElement.className = 'badge badge-secure';
            badgeElement.textContent = 'Secure Mode';
        }

        updateSQLPreview();
    }

    if (tabVuln && tabSecure) {
        tabVuln.addEventListener('click', () => setMode('vulnerable'));
        tabSecure.addEventListener('click', () => setMode('secure'));
    }

    queryInput.addEventListener('input', updateSQLPreview);

    // Initial load state
    setMode(currentMode);
}
