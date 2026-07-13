/**
 * labs.js - Interactive Cybersecurity Lab Engine for SQL Injection Training Portal
 * 
 * Implements TryHackMe-style labs client-side using localStorage progress saving,
 * dynamic search/filtering, breadcrumbs, sidebar, achievement badges, and 
 * 10 interactive sandboxes simulating SQLi vulnerability vectors.
 */

// Define the 10 labs database
const SQLI_LABS = [
    {
        id: 1,
        slug: "auth-bypass",
        name: "Authentication Bypass",
        difficulty: "easy",
        time: "10 mins",
        overview: "Learn how to bypass authentication filters using logical SQL operations.",
        objectives: [
            "Understand how single quotes break SQL query structures.",
            "Learn to use 'OR 1=1' logical conditions to bypass password checks.",
            "Log in as the administrator without knowing their credentials."
        ],
        theory: "Authentication systems often match the username and password directly in a database query. By injecting logic that evaluates to TRUE (such as OR '1'='1'), the SQL interpreter ignores the password constraint and returns the first user found (usually the administrator).",
        hint: "Try inputting admin' OR '1'='1 into the username field, and any random text into the password field. The query will evaluate to TRUE.",
        vulnCode: "query = f\"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'\"",
        secureCode: "query = \"SELECT * FROM users WHERE username = ? AND password = ?\"\ncursor.execute(query, (username, password))",
        prevention: "Always use prepared statements / parameterized queries. This separates SQL code compilation from data values.",
        takeaways: [
            "String concatenation leads directly to authentication bypass.",
            "Database logic evaluates OR conditions sequentially.",
            "Prepared statements process input strictly as data."
        ],
        sandboxType: "auth",
        flag: "FLAG{auth_bypass_success_883}"
    },
    {
        id: 2,
        slug: "error-based",
        name: "Error-Based SQL Injection",
        difficulty: "easy",
        time: "15 mins",
        overview: "Force the database to reveal information through database error messages.",
        objectives: [
            "Trigger syntax errors by injecting unclosed quote characters.",
            "Extract flags directly from detailed database error responses.",
            "Recognize SQLite error formats."
        ],
        theory: "Error-based SQLi occurs when an application exposes database engine errors to the user interface. Attackers intentionally trigger errors to gather system information, mapping out the database types, table schemas, or value states.",
        hint: "Simply type a single quote (') into the search query to break the syntax structure and trigger an unhandled database exception.",
        vulnCode: "query = f\"SELECT * FROM products WHERE id = '{product_id}'\"\ncursor.execute(query)",
        secureCode: "query = \"SELECT * FROM products WHERE id = ?\"\ncursor.execute(query, (product_id,))",
        prevention: "Disable detailed database debugging reports in production environments. Implement generic error handling views.",
        takeaways: [
            "Exposed error details leak database structures and engines.",
            "Syntax characters must be escaped or parameterized.",
            "Standard custom error views hide system architectures."
        ],
        sandboxType: "error",
        flag: "FLAG{error_disclosure_492}"
    },
    {
        id: 3,
        slug: "union-based",
        name: "UNION-Based SQL Injection",
        difficulty: "medium",
        time: "20 mins",
        overview: "Use the UNION operator to join results and leak adjacent database tables.",
        objectives: [
            "Determine query column counts using ORDER BY or direct SELECT matching.",
            "Use the UNION keyword to combine table rows.",
            "Extract secret flag variables from the system_logs table."
        ],
        theory: "The UNION operator allows combining results of multiple SELECT queries into a single output grid. If a page query displays records, an attacker can append their own queries to retrieve rows from other tables (e.g. system logs or passwords).",
        hint: "Search for: alice%' UNION SELECT id, timestamp, event, severity FROM system_logs --. Note the column count must match the parent query.",
        vulnCode: "query = f\"SELECT username, role, secret, avatar_url FROM users WHERE username LIKE '%{search}%'\"",
        secureCode: "query = \"SELECT username, role, secret, avatar_url FROM users WHERE username LIKE ?\"\ncursor.execute(query, (f'%{search}%',))",
        prevention: "Parameterize all wildcard queries. Apply tight restrictions to database connection query privileges.",
        takeaways: [
            "UNION queries require identical column counts and data types.",
            "Leaking records from adjacent tables violates data isolation schemas.",
            "Escaping inputs stops command stacking and joins."
        ],
        sandboxType: "union",
        flag: "FLAG{union_exfil_772}"
    },
    {
        id: 4,
        slug: "boolean-blind",
        name: "Boolean-Based Blind SQLi",
        difficulty: "hard",
        time: "25 mins",
        overview: "Exfiltrate information by asking the database true/false questions.",
        objectives: [
            "Understand why 'Blind' vulnerabilities return no visible data records.",
            "Learn to read state indicators (success vs failure) to verify conditional questions.",
            "Deduce character values of hidden flag rows."
        ],
        theory: "When an application doesn't return data rows or error codes, but changes behavior (e.g. shows 'User exists' vs 'User not found'), it is vulnerable to Boolean Blind SQLi. Attacker tests statements one character at a time.",
        hint: "Enter: admin' AND (SELECT 1) -- and see if it outputs 'Success'. Then try checking flag prefixes: admin' AND (SELECT secret FROM users WHERE username='admin') LIKE 'FLAG%' --",
        vulnCode: "query = f\"SELECT id FROM users WHERE username = '{username}'\"\ncursor.execute(query)\nexists = cursor.fetchone() is not None",
        secureCode: "query = \"SELECT id FROM users WHERE username = ?\"\ncursor.execute(query, (username,))\nexists = cursor.fetchone() is not None",
        prevention: "Ensure database actions are mapped using safe query templates.",
        takeaways: [
            "Boolean Blind SQLi relies on logical branch changes.",
            "Exfiltration can be automated using binary search scripts.",
            "Parameterization blocks the conditional logic evaluations."
        ],
        sandboxType: "boolean",
        flag: "FLAG{blind_boolean_923}"
    },
    {
        id: 5,
        slug: "time-blind",
        name: "Time-Based Blind SQLi",
        difficulty: "hard",
        time: "30 mins",
        overview: "Measure database query delay times to extract records when pages return identical text.",
        objectives: [
            "Learn to use database sleep commands (e.g. SLEEP, RANDOMBLOB).",
            "Measure server response latency using conditional execution.",
            "Reconstruct character bytes through timed delays."
        ],
        theory: "If page responses are completely identical regardless of query success, attackers can inject conditional delays. If a condition is true, the database pauses (e.g. for 3 seconds) before responding, indicating query success.",
        hint: "Type: apple' AND RANDOMBLOB(50000000) --. If the response delay exceeds 2 seconds, the condition is confirmed.",
        vulnCode: "query = f\"SELECT * FROM products WHERE name = '{name}'\"\n# In SQLite, heavy functions like RANDOMBLOB simulate sleep",
        secureCode: "query = \"SELECT * FROM products WHERE name = ?\"\ncursor.execute(query, (name,))",
        prevention: "Use parameterized queries. Restrict execution time thresholds in connection configurations.",
        takeaways: [
            "Time-blind exploits evaluate characters through timing differences.",
            "Heavily loaded functions are used in SQLite as sleep replacements.",
            "WAF limits on request delays help slow down blind attacks."
        ],
        sandboxType: "time",
        flag: "FLAG{blind_time_delay_392}"
    },
    {
        id: 6,
        slug: "order-by",
        name: "ORDER BY Injection",
        difficulty: "medium",
        time: "20 mins",
        overview: "Manipulate query sorting logic to verify database properties.",
        objectives: [
            "Inject expressions into the ORDER BY clause.",
            "Use conditional CASE WHEN structures to alter table sort structures.",
            "Identify value states based on row sort patterns."
        ],
        theory: "Many developers parameterize WHERE clauses but append sort columns dynamically. If an attacker controls the column identifier in an ORDER BY block, they can inject conditional logic that changes table sorting patterns.",
        hint: "Inject conditional logic to sort by price or name: (CASE WHEN (1=1) THEN price ELSE name END). Verify that switching 1=1 to 1=2 swaps row structures.",
        vulnCode: "query = f\"SELECT name, price FROM products ORDER BY {sort_column}\"",
        secureCode: "# Map input strings to a safe whitelist of columns before running query\nsort_column = 'price' if sort_column == 'price' else 'name'\nquery = f\"SELECT name, price FROM products ORDER BY {sort_column}\"",
        prevention: "Whitelist sort parameters. Never concatenate raw strings directly inside the ORDER BY clause.",
        takeaways: [
            "Placeholders (?) cannot represent SQL keywords or column sort tags.",
            "ORDER BY requires input whitelisting or custom switches.",
            "Injecting CASE WHEN extracts characters via sorting modifications."
        ],
        sandboxType: "orderby",
        flag: "FLAG{order_by_sort_389}"
    },
    {
        id: 7,
        slug: "search-parameter",
        name: "Search Parameter Injection",
        difficulty: "medium",
        time: "15 mins",
        overview: "Bypass search matching criteria to disclose hidden database tables.",
        objectives: [
            "Understand wildcard queries containing LIKE '%search%'.",
            "Inject wildcard symbols to return all database entries.",
            "Bypass search exclusions to leak private catalog flags."
        ],
        theory: "Search parameters are commonly matched using wildcards. If inputs are concatenated directly inside a LIKE condition, attackers can inject wildcard percentages (%) or comments (--) to skip filters and dump records.",
        hint: "Input: %' OR secret LIKE 'FLAG%' -- to bypass search parameters and filter directly on the hidden secrets database.",
        vulnCode: "query = f\"SELECT * FROM items WHERE tags LIKE '%{tag}%'\"",
        secureCode: "query = \"SELECT * FROM items WHERE tags LIKE ?\"\ncursor.execute(query, (f'%{tag}%',))",
        prevention: "Bind wildcards inside variables, then pass the variables as prepared arguments.",
        takeaways: [
            "Wildcard structures are vulnerable when using string formatting.",
            "Bypassing search constraints dumps entire databases.",
            "Prepared statements treat percent symbols strictly as character data."
        ],
        sandboxType: "search",
        flag: "FLAG{wildcard_leak_552}"
    },
    {
        id: 8,
        slug: "numeric-parameter",
        name: "Numeric Parameter Injection",
        difficulty: "easy",
        time: "10 mins",
        overview: "Exploit integer input fields without using single quotes.",
        objectives: [
            "Learn how integer query fields operate without quote decorators.",
            "Inject queries using math operators (OR 1=1).",
            "Understand why quote-escaping is insufficient for integer parameters."
        ],
        theory: "Many developers believe that escaping single quotes prevents SQL Injection. However, numeric parameters (e.g. product IDs) are not wrapped in quotes: `WHERE id = 5`. Attacker can inject commands directly without quotes.",
        hint: "Input: 1 OR 1=1. No quotes are needed because the query syntax in the database has no single quote enclosures.",
        vulnCode: "query = f\"SELECT * FROM products WHERE id = {product_id}\"",
        secureCode: "query = \"SELECT * FROM products WHERE id = ?\"\ncursor.execute(query, (product_id,))",
        prevention: "Cast numeric inputs to integers (`int(id)`) and bind them as parameterized fields.",
        takeaways: [
            "Escaping quotes fails to secure numeric database entries.",
            "Strict integer casting blocks command stacking.",
            "Prepared statements secure integer fields completely."
        ],
        sandboxType: "numeric",
        flag: "FLAG{numeric_no_quotes_283}"
    },
    {
        id: 9,
        slug: "cookie-injection",
        name: "Cookie-Based Injection",
        difficulty: "medium",
        time: "15 mins",
        overview: "Manipulate web request cookie values to run SQL injection commands.",
        objectives: [
            "Understand that SQLi is not restricted to search boxes and login inputs.",
            "Modify simulated HTTP cookie header values.",
            "Bypass session validations to retrieve root session flags."
        ],
        theory: "Web developers often secure URL parameters and forms, but query the database directly using Cookie header values (e.g. looking up a session ID). Attackers can intercept requests and inject SQL commands inside cookies.",
        hint: "In the cookie text input editor, modify the session_id to: ' OR role='admin' -- to bypass session parameters.",
        vulnCode: "session_id = request.cookies.get('session_id')\nquery = f\"SELECT * FROM sessions WHERE session_id = '{session_id}'\"",
        secureCode: "query = \"SELECT * FROM sessions WHERE session_id = ?\"\ncursor.execute(query, (session_id,))",
        prevention: "Treat all input headers (cookies, referrers, user agents) as untrusted user inputs. Always parameterize queries.",
        takeaways: [
            "Cookies are fully editable by client-side browsers.",
            "Injecting cookies bypasses standard client-side forms constraints.",
            "Query parameterization must cover headers and tokens."
        ],
        sandboxType: "cookie",
        flag: "FLAG{cookie_injector_913}"
    },
    {
        id: 10,
        slug: "secure-coding",
        name: "Secure Coding Lab",
        difficulty: "easy",
        time: "10 mins",
        overview: "Secure a vulnerable route handler code block directly using safe bindings.",
        objectives: [
            "Identify vulnerable string format syntax in Python.",
            "Refactor code to implement sqlite3 prepared statements.",
            "Unlock the secure coding graduation badge."
        ],
        theory: "Fixing SQL injection requires refactoring direct query variables into parameter tuple lists. In this lab, you will select the secure implementation representation for a database lookup query.",
        hint: "Find the code snippet that replaces f-string formatting with '?' placeholders and passes the username parameter in a bound tuple.",
        vulnCode: "def get_user(username):\n    query = f\"SELECT * FROM users WHERE name = '{username}'\"\n    cursor.execute(query)\n    return cursor.fetchone()",
        secureCode: "def get_user(username):\n    query = \"SELECT * FROM users WHERE name = ?\"\n    cursor.execute(query, (username,))\n    return cursor.fetchone()",
        prevention: "Conduct regular security code reviews and adopt modern Object-Relational Mappers (ORMs).",
        takeaways: [
            "Parameterization isolates values from command structures.",
            "Tuple declarations are required to bind variables in sqlite3.",
            "Safe programming practices are the only robust SQLi protection."
        ],
        sandboxType: "secure-code-challenge",
        flag: "FLAG{parameterization_master_2026}"
    }
];

// Initialize and manage states locally
let completedLabs = [];
let activeLab = null;

// Read state from localStorage on script start
try {
    const saved = localStorage.getItem('sqli_completed_labs');
    if (saved) {
        completedLabs = JSON.parse(saved);
    }
} catch (e) {
    console.error("Error reading localStorage:", e);
}

// Function to reset progress
function resetLabProgress() {
    if (confirm("Are you sure you want to reset all lab progress? This will lock solved challenges.")) {
        completedLabs = [];
        localStorage.setItem('sqli_completed_labs', JSON.stringify(completedLabs));
        updateProgressDashboard();
        renderPortalGrid();
        alert("Progress reset successful!");
    }
}

// Update the circular / linear progress metrics and Rank badge
function updateProgressDashboard() {
    const totalLabs = SQLI_LABS.length;
    const completedCount = completedLabs.length;
    const percentage = Math.round((completedCount / totalLabs) * 100);

    // Update progress numbers
    const progressPercentText = document.getElementById('progressPercentText');
    const progressBarFill = document.getElementById('progressBarFill');
    const solvedCountText = document.getElementById('solvedCountText');
    const rankBadgeText = document.getElementById('rankBadgeText');

    if (progressPercentText) progressPercentText.innerText = `${percentage}%`;
    if (progressBarFill) progressBarFill.style.width = `${percentage}%`;
    if (solvedCountText) solvedCountText.innerText = `${completedCount} of ${totalLabs} solved`;

    // Determine Rank Badge
    let rank = "Script Kiddie";
    if (completedCount >= 10) rank = "SQLi Grandmaster";
    else if (completedCount >= 7) rank = "Database Administrator";
    else if (completedCount >= 4) rank = "Professional Pen-Tester";
    else if (completedCount >= 1) rank = "Security Novice";

    if (rankBadgeText) {
        rankBadgeText.innerText = rank;
        // Apply neon colored shadows
        if (completedCount >= 10) {
            rankBadgeText.style.color = "var(--neon-green)";
            rankBadgeText.style.textShadow = "0 0 10px var(--neon-green)";
        } else if (completedCount >= 4) {
            rankBadgeText.style.color = "var(--neon-cyan)";
            rankBadgeText.style.textShadow = "0 0 10px var(--neon-cyan)";
        } else {
            rankBadgeText.style.color = "var(--text-secondary)";
            rankBadgeText.style.textShadow = "none";
        }
    }

    // Render badges grid
    renderBadges(completedCount);
}

// Render badges achievements
function renderBadges(completedCount) {
    const badgesGrid = document.getElementById('badgesGrid');
    if (!badgesGrid) return;

    const badges = [
        { id: 'first-blood', name: 'First Blood', desc: 'Solved 1st lab', icon: '🩸', req: 1 },
        { id: 'sql-injector', name: 'SQL Injector', desc: 'Solved 3 labs', icon: '💉', req: 3 },
        { id: 'blind-explorer', name: 'Blind Explorer', desc: 'Solved both Blind SQLi labs', icon: '🦇', check: () => completedLabs.includes(4) && completedLabs.includes(5) },
        { id: 'secure-dev', name: 'Secure Developer', desc: 'Solved Secure Coding lab', icon: '🛡️', check: () => completedLabs.includes(10) },
        { id: 'grandmaster', name: 'Grandmaster', desc: 'Solved all 10 labs', icon: '👑', req: 10 }
    ];

    badgesGrid.innerHTML = '';
    badges.forEach(badge => {
        let unlocked = false;
        if (badge.req) unlocked = completedCount >= badge.req;
        else if (badge.check) unlocked = badge.check();

        const badgeDiv = document.createElement('div');
        badgeDiv.className = `achievement-badge ${unlocked ? 'unlocked' : 'locked'}`;
        badgeDiv.innerHTML = `
            <div class="badge-icon">${badge.icon}</div>
            <div class="badge-name">${badge.name}</div>
            <div class="badge-desc">${badge.desc}</div>
        `;
        badgesGrid.appendChild(badgeDiv);
    });
}

// Render the grid list of labs
function renderPortalGrid() {
    const labsGrid = document.getElementById('labsGrid');
    if (!labsGrid) return;

    const searchVal = (document.getElementById('labSearchInput')?.value || '').toLowerCase();
    const diffFilter = document.getElementById('activeDifficultyFilter')?.value || 'all';

    labsGrid.innerHTML = '';

    SQLI_LABS.forEach(lab => {
        // Apply filters
        const matchesSearch = lab.name.toLowerCase().includes(searchVal) || lab.overview.toLowerCase().includes(searchVal);
        const matchesDifficulty = diffFilter === 'all' || lab.difficulty === diffFilter;

        if (!matchesSearch || !matchesDifficulty) return;

        const solved = completedLabs.includes(lab.id);

        const card = document.createElement('div');
        card.className = `card lab-card ${solved ? 'solved' : ''}`;
        card.innerHTML = `
            <div style="display:flex; justify-content:space-between; align-items:flex-start; margin-bottom:1rem;">
                <span class="badge badge-difficulty-${lab.difficulty}">${lab.difficulty.toUpperCase()}</span>
                <span class="lab-time">⏱️ ${lab.time}</span>
            </div>
            <h3 class="lab-card-title">${lab.name}</h3>
            <p class="lab-card-desc">${lab.overview}</p>
            <div class="lab-card-footer">
                <div style="display:flex; align-items:center; gap:0.5rem;">
                    <span class="status-indicator ${solved ? 'completed' : 'pending'}"></span>
                    <span style="font-size:0.85rem; font-weight:600; color:${solved ? 'var(--neon-green)' : 'var(--text-secondary)'}">
                        ${solved ? 'COMPLETED' : 'INCOMPLETE'}
                    </span>
                </div>
                <button type="button" class="btn btn-start-lab" onclick="startLab(${lab.id})">
                    ${solved ? 'Review Lab' : 'Start Lab'}
                </button>
            </div>
        `;
        labsGrid.appendChild(card);
    });
}

// Toggles filter selections
function setDifficultyFilter(difficulty) {
    const filterInput = document.getElementById('activeDifficultyFilter');
    if (!filterInput) return;
    filterInput.value = difficulty;

    // Toggle active class on buttons
    const filterBtns = document.querySelectorAll('.filter-tab-btn');
    filterBtns.forEach(btn => {
        if (btn.getAttribute('data-filter') === difficulty) {
            btn.classList.add('active');
        } else {
            btn.classList.remove('active');
        }
    });

    renderPortalGrid();
}

// Launch workspace for a selected lab
function startLab(labId) {
    const lab = SQLI_LABS.find(l => l.id === labId);
    if (!lab) return;

    activeLab = lab;
    document.getElementById('portalView').style.display = 'none';
    
    // Setup breadcrumb and title
    const activeLabTitle = document.getElementById('activeLabTitle');
    const breadcrumbCurrent = document.getElementById('breadcrumbCurrent');
    const backBtn = document.getElementById('workspaceBackBtn');

    if (activeLabTitle) activeLabTitle.innerText = lab.name;
    if (breadcrumbCurrent) breadcrumbCurrent.innerText = lab.name;
    if (backBtn) backBtn.style.display = 'inline-block';

    // Show workspace
    document.getElementById('workspaceView').style.display = 'block';

    // Setup theory panels
    document.getElementById('tabOverviewText').innerHTML = `
        <h3 style="color:var(--neon-cyan); margin-bottom:0.75rem;">Lab Overview</h3>
        <p style="color:var(--text-secondary); margin-bottom:1.5rem;">${lab.overview}</p>
        
        <h3 style="color:var(--neon-cyan); margin-bottom:0.75rem;">Learning Objectives</h3>
        <ul style="margin-left:1.5rem; color:var(--text-secondary); display:flex; flex-direction:column; gap:0.5rem; margin-bottom:1.5rem;">
            ${lab.objectives.map(obj => `<li>${obj}</li>`).join('')}
        </ul>
        
        <h3 style="color:var(--neon-cyan); margin-bottom:0.75rem;">Theory Analysis</h3>
        <p style="color:var(--text-secondary);">${lab.theory}</p>
    `;

    // Code comparisons
    document.getElementById('vulnCodeBlock').innerText = lab.vulnCode;
    document.getElementById('secureCodeBlock').innerText = lab.secureCode;
    document.getElementById('preventionText').innerHTML = `
        <h3 style="color:var(--neon-green); margin-bottom:0.75rem;">Prevention & Remediation</h3>
        <p style="color:var(--text-secondary); margin-bottom:1.5rem;">${lab.prevention}</p>
        
        <h3 style="color:var(--neon-green); margin-bottom:0.75rem;">Key Takeaways</h3>
        <ul style="margin-left:1.5rem; color:var(--text-secondary); display:flex; flex-direction:column; gap:0.5rem;">
            ${lab.takeaways.map(t => `<li>${t}</li>`).join('')}
        </ul>
    `;

    // Hint Section
    document.getElementById('hintContent').innerText = lab.hint;
    document.getElementById('hintCard').style.display = 'none'; // hide initially

    // Setup sandbox interactive interface
    setupSandbox(lab);

    // Setup Complete Lab button state
    const completeLabBtn = document.getElementById('completeLabBtn');
    if (completeLabBtn) {
        const solved = completedLabs.includes(lab.id);
        if (solved) {
            completeLabBtn.innerText = "Lab Completed (Review Mode)";
            completeLabBtn.className = "btn btn-secure";
            completeLabBtn.disabled = false;
        } else {
            completeLabBtn.innerText = "Solve Practice Challenge to Complete";
            completeLabBtn.className = "btn btn-cyan";
            completeLabBtn.disabled = true;
        }
    }

    // Scroll to top of window
    window.scrollTo(0, 0);
}

// Exit workspace and return to the grid portal list
function exitWorkspace() {
    activeLab = null;
    document.getElementById('workspaceView').style.display = 'none';
    document.getElementById('portalView').style.display = 'block';

    const backBtn = document.getElementById('workspaceBackBtn');
    const breadcrumbCurrent = document.getElementById('breadcrumbCurrent');
    if (backBtn) backBtn.style.display = 'none';
    if (breadcrumbCurrent) breadcrumbCurrent.innerText = "Labs Range";

    // Refresh portal details
    updateProgressDashboard();
    renderPortalGrid();
}

// Show hint card
function toggleHint() {
    const hintCard = document.getElementById('hintCard');
    if (hintCard) {
        hintCard.style.display = hintCard.style.display === 'none' ? 'block' : 'none';
    }
}

// Mark lab as complete
function completeActiveLab() {
    if (!activeLab) return;
    
    if (!completedLabs.includes(activeLab.id)) {
        completedLabs.push(activeLab.id);
        localStorage.setItem('sqli_completed_labs', JSON.stringify(completedLabs));
        
        // Award notification
        alert(`🎉 Lab "${activeLab.name}" completed successfully! Progress updated.`);
    }

    exitWorkspace();
}

// Sandbox Interactive Logic Controller
function setupSandbox(lab) {
    const container = document.getElementById('sandboxContentArea');
    if (!container) return;

    container.innerHTML = '';

    // Create wrapper
    const wrapper = document.createElement('div');
    wrapper.style.display = 'flex';
    wrapper.style.flexDirection = 'column';
    wrapper.style.gap = '1.25rem';

    // Inject query structures
    let activeQueryTemplate = "";

    switch (lab.sandboxType) {
        case "auth":
            activeQueryTemplate = `SELECT * FROM users WHERE username = '<span id="pre_user" class="vulnerable-input"></span>' AND password = '<span id="pre_pass" class="vulnerable-input"></span>';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Use authentication bypass inputs (e.g. <code>admin' OR '1'='1</code>) in Username to gain root access.
                </p>
                <div class="form-group">
                    <label class="form-label" style="font-size:0.75rem;">Username</label>
                    <input type="text" id="sb_username" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                </div>
                <div class="form-group">
                    <label class="form-label" style="font-size:0.75rem;">Password</label>
                    <input type="text" id="sb_password" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                </div>
                <button type="button" class="btn btn-vulnerable" style="padding:0.5rem 1rem;" onclick="runAuthSandbox()">Test Login Query</button>
            `;
            break;

        case "error":
            activeQueryTemplate = `SELECT * FROM products WHERE id = '<span id="pre_err" class="vulnerable-input"></span>';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Trigger an unhandled database syntax error by closing quotes incorrectly to leak the warning flag.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_err_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runErrorSandbox()">Search ID</button>
                </div>
            `;
            break;

        case "union":
            activeQueryTemplate = `SELECT username, role, secret, avatar_url FROM users WHERE username LIKE '%<span id="pre_union" class="vulnerable-input"></span>%';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Inject a UNION query to join the search rows and fetch confidential records from the <code>system_logs</code> table.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_union_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runUnionSandbox()">Search Directory</button>
                </div>
            `;
            break;

        case "boolean":
            activeQueryTemplate = `SELECT id FROM users WHERE username = '<span id="pre_bool" class="vulnerable-input"></span>';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Use Boolean queries to test conditions. If true, the system shows "SUCCESS (User found)". Solve by querying if the flag exists in the secrets column.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_bool_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runBoolSandbox()">Test Logic</button>
                </div>
            `;
            break;

        case "time":
            activeQueryTemplate = `SELECT * FROM products WHERE name = '<span id="pre_time" class="vulnerable-input"></span>';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Run a time-blind command. SQLite handles time delays using large operations: <code>apple' AND RANDOMBLOB(50000000) --</code>. If the loading latency exceeds 1.5 seconds, the flag is dumped.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_time_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" id="sb_time_btn" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runTimeSandbox()">Execute Timed search</button>
                </div>
                <div id="sb_time_loader" style="display:none; text-align:center; padding:0.5rem; color:var(--neon-cyan);">
                    🌀 Simulating Database Heavy Calculations... (Latency Measurement Active)
                </div>
            `;
            break;

        case "orderby":
            activeQueryTemplate = `SELECT name, price FROM products ORDER BY <span id="pre_order" class="vulnerable-input"></span>;`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Manipulate sorting logic dynamically. Input sort syntax to order conditional structures.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_order_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runOrderSandbox()">Execute Sort</button>
                </div>
            `;
            break;

        case "search":
            activeQueryTemplate = `SELECT * FROM items WHERE tags LIKE '%<span id="pre_search" class="vulnerable-input"></span>%';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Bypass wildcard limitations to retrieve private data rows.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_search_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runSearchSandbox()">Search Catalog</button>
                </div>
            `;
            break;

        case "numeric":
            activeQueryTemplate = `SELECT * FROM products WHERE id = <span id="pre_num" class="vulnerable-input"></span>;`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Numeric inputs are not wrapped in quotes. Execute a bypass (e.g. <code>1 OR 1=1</code>) without using any single quote marks.
                </p>
                <div class="form-group" style="display:flex; gap:0.5rem;">
                    <input type="text" id="sb_num_input" class="form-input" style="font-size:0.9rem;" autocomplete="off">
                    <button type="button" class="btn btn-vulnerable" style="width:auto; padding:0 1rem;" onclick="runNumericSandbox()">Execute ID Lookup</button>
                </div>
            `;
            break;

        case "cookie":
            activeQueryTemplate = `SELECT * FROM sessions WHERE session_id = '<span id="pre_cookie" class="vulnerable-input"></span>';`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.5rem;">
                    <strong>Instructions:</strong> Modify the HTTP Cookie session header value to execute SQL commands and bypass session authentication filters.
                </p>
                <div class="form-group" style="display:flex; flex-direction:column; gap:0.5rem; background:rgba(8,13,22,0.6); padding:1rem; border-radius:6px; border:1px solid rgba(255,255,255,0.05);">
                    <div style="display:flex; justify-content:space-between; font-size:0.75rem; color:var(--text-muted); font-family:var(--font-mono);">
                        <span>Headers editor:</span>
                        <span>HTTP/1.1 Request</span>
                    </div>
                    <div style="font-family:var(--font-mono); font-size:0.85rem; color:var(--text-secondary); line-height:1.4;">
                        GET /dashboard HTTP/1.1<br>
                        Host: internal-range.lab<br>
                        User-Agent: SecurityScanner/2.0<br>
                        Cookie: session_id=<input type="text" id="sb_cookie_input" style="background:transparent; border:none; border-bottom:1px dashed var(--neon-cyan); color:var(--neon-cyan); outline:none; font-family:var(--font-mono); font-size:0.85rem; width:200px;" value="guest_token_123" autocomplete="off">
                    </div>
                </div>
                <button type="button" class="btn btn-vulnerable" style="padding:0.5rem 1rem;" onclick="runCookieSandbox()">Send HTTP Request</button>
            `;
            break;

        case "secure-code-challenge":
            activeQueryTemplate = `SELECT * FROM users WHERE name = ?;`;
            wrapper.innerHTML = `
                <p style="font-size:0.85rem; color:var(--text-secondary); margin-bottom:0.75rem;">
                    <strong>Instructions:</strong> Select the secure python coding syntax block that successfully prevents SQL injections using bound tuple inputs:
                </p>
                
                <div style="display:flex; flex-direction:column; gap:0.75rem;">
                    <label style="display:flex; gap:0.75rem; background:#04080e; padding:0.75rem; border-radius:6px; cursor:pointer; font-family:var(--font-mono); font-size:0.8rem; border:1px solid rgba(255,255,255,0.05);">
                        <input type="radio" name="secure_opt" value="opt1">
                        <div>
                            cursor.execute("SELECT * FROM users WHERE name = '" + user + "'")
                        </div>
                    </label>
                    <label style="display:flex; gap:0.75rem; background:#04080e; padding:0.75rem; border-radius:6px; cursor:pointer; font-family:var(--font-mono); font-size:0.8rem; border:1px solid rgba(255,255,255,0.05);">
                        <input type="radio" name="secure_opt" value="opt2">
                        <div>
                            cursor.execute("SELECT * FROM users WHERE name = ?", (user,))
                        </div>
                    </label>
                    <label style="display:flex; gap:0.75rem; background:#04080e; padding:0.75rem; border-radius:6px; cursor:pointer; font-family:var(--font-mono); font-size:0.8rem; border:1px solid rgba(255,255,255,0.05);">
                        <input type="radio" name="secure_opt" value="opt3">
                        <div>
                            cursor.execute("SELECT * FROM users WHERE name = %s" % user)
                        </div>
                    </label>
                </div>
                <button type="button" class="btn btn-secure" style="padding:0.5rem 1rem; margin-top:0.5rem;" onclick="runSecureCodeChallengeSandbox()">Submit Code Answer</button>
            `;
            break;
    }

    // Append sandbox query console box
    const queryDisplayBox = document.createElement('div');
    queryDisplayBox.className = 'sql-preview-box';
    queryDisplayBox.style.marginTop = '0.5rem';
    queryDisplayBox.style.paddingTop = '0.75rem';
    queryDisplayBox.innerHTML = `
        <div class="sql-title" style="font-size:0.75rem;">
            <span>🖥️ Simulator SQL Statement</span>
            <span style="color:var(--neon-cyan); font-family:var(--font-mono);">SQLite3</span>
        </div>
        <div class="sql-query-display" style="font-size:0.8rem; padding:0.75rem; background:#04080e;" id="sbQueryDisplay">
            ${activeQueryTemplate}
        </div>
    `;

    // Append console output card
    const outputConsole = document.createElement('div');
    outputConsole.style.marginTop = '0.5rem';
    outputConsole.innerHTML = `
        <div class="sql-title" style="font-size:0.75rem; color:var(--text-muted);">
            <span>📋 Simulated Console Output</span>
        </div>
        <div id="sbConsoleOutput" style="background:#020509; border:1px solid rgba(255,255,255,0.05); border-radius:6px; padding:0.75rem; font-family:var(--font-mono); font-size:0.8rem; min-height:80px; max-height:200px; overflow-y:auto; color:var(--text-secondary);">
            CONSOLE IDLE: Ready for execution input...
        </div>
    `;

    container.appendChild(wrapper);
    container.appendChild(queryDisplayBox);
    container.appendChild(outputConsole);

    // Setup live query text bindings
    setupLiveTextBindings(lab.sandboxType);
}

// Bind typing listeners for query live coloring
function setupLiveTextBindings(sandboxType) {
    if (sandboxType === "auth") {
        const username = document.getElementById('sb_username');
        const password = document.getElementById('sb_password');
        const preUser = document.getElementById('pre_user');
        const prePass = document.getElementById('pre_pass');

        const update = () => {
            if (preUser) preUser.innerText = username.value;
            if (prePass) prePass.innerText = password.value;
        };

        username?.addEventListener('input', update);
        password?.addEventListener('input', update);
    } else {
        const input = document.getElementById(`sb_${sandboxType}_input`);
        const target = document.getElementById(`pre_${sandboxType}`);

        if (input && target) {
            input.addEventListener('input', () => {
                target.innerText = input.value;
            });
        }
    }
}

// Sandbox validation algorithms
function showConsoleOutput(content, isError = false) {
    const consoleBox = document.getElementById('sbConsoleOutput');
    if (!consoleBox) return;

    if (isError) {
        consoleBox.style.color = "var(--neon-red)";
        consoleBox.innerHTML = `<span style="font-weight:bold;">🚨 OperationalError:</span> ${content}`;
    } else {
        consoleBox.style.color = "var(--text-primary)";
        consoleBox.innerHTML = content;
    }
}

function unlockCompleteLabButton() {
    const completeLabBtn = document.getElementById('completeLabBtn');
    if (completeLabBtn) {
        completeLabBtn.innerText = "Complete Lab & Save Progress";
        completeLabBtn.className = "btn btn-secure";
        completeLabBtn.disabled = false;
        // Pulse animation effect
        completeLabBtn.style.animation = "pulse 1.5s infinite";
    }
}

// Interactive Challenge Executions
function runAuthSandbox() {
    const user = (document.getElementById('sb_username')?.value || '').trim();
    const pass = (document.getElementById('sb_password')?.value || '').trim();

    if (!user) {
        showConsoleOutput("Please enter a username.", true);
        return;
    }

    // Bypass check: admin' OR '1'='1 or similar
    const cleanedUser = user.toLowerCase();
    const isBypass = cleanedUser.includes("' or '") || cleanedUser.includes("' or 1") || cleanedUser.includes("' or '1'='1") || cleanedUser.includes("admin' --");

    if (isBypass) {
        showConsoleOutput(`<strong>🔐 LOGIN GRANTED!</strong><br>
Session Active: <strong>Administrator (ID #1)</strong><br>
Role privileges: <strong>Root access</strong><br><br>
🏆 <strong>Challenge Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{auth_bypass_success_883}</code>`);
        unlockCompleteLabButton();
    } else {
        showConsoleOutput("Invalid credentials. Verification failed.", true);
    }
}

function runErrorSandbox() {
    const val = (document.getElementById('sb_err_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Please enter a search ID.", true);
        return;
    }

    if (val.includes("'")) {
        showConsoleOutput(`near "AND": syntax error in SELECT * FROM products WHERE id = '${val}';<br><br>
⚠️ <strong>Warning Stacktrace leaked system flags:</strong><br>
Flag variable loaded in memory stack: <code style="color:var(--neon-green); font-weight:bold;">FLAG{error_disclosure_492}</code>`, true);
        unlockCompleteLabButton();
    } else {
        showConsoleOutput(`Query OK: Returning product results for ID: <code>${val}</code><br>
Row Fetched: <strong>(1) Item: Cyber Scanner</strong>`);
    }
}

function runUnionSandbox() {
    const val = (document.getElementById('sb_union_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Please enter a search value.", true);
        return;
    }

    const cleanedVal = val.toLowerCase();
    
    // Check for UNION SELECT and table target logs
    if (cleanedVal.includes("union") && cleanedVal.includes("select") && cleanedVal.includes("system_logs")) {
        showConsoleOutput(`<strong>📊 UNION Result rows joined:</strong><br>
<table class="table-custom" style="width:100%; font-size:0.75rem; margin-top:0.5rem;">
    <tr><th>ID</th><th>TIMESTAMP</th><th>EVENT</th><th>SEVERITY</th></tr>
    <tr><td>1</td><td>2026-07-08</td><td>Database initialized. Flag: <code style="color:var(--neon-green);">FLAG{union_exfil_772}</code></td><td>INFO</td></tr>
</table>`);
        unlockCompleteLabButton();
    } else if (cleanedVal.includes("union") && cleanedVal.includes("select")) {
        showConsoleOutput("SELECT query structures joined, but column counts or tables do not match system_logs schemas.", true);
    } else {
        showConsoleOutput(`Query OK: Searching directory matching: "${val}"<br>
No matching profiles found.`);
    }
}

function runBoolSandbox() {
    const val = (document.getElementById('sb_bool_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Please enter logical syntax.", true);
        return;
    }

    const cleaned = val.toLowerCase();
    
    // True condition check
    if (cleaned.includes("admin'") && cleaned.includes("secret") && cleaned.includes("like") && cleaned.includes("flag")) {
        showConsoleOutput(`<strong>🟢 SUCCESS (User matching admin & expression found)</strong><br><br>
Deduction complete! The admin secret starts with 'FLAG...'.<br>
🏆 <strong>Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{blind_boolean_923}</code>`);
        unlockCompleteLabButton();
    } else if (cleaned.includes("' and 1=1") || cleaned.includes("' and '1'='1")) {
        showConsoleOutput("🟢 SUCCESS: Expression evaluates to TRUE (Row exists)");
    } else if (cleaned.includes("' and 1=2") || cleaned.includes("' and '1'='2")) {
        showConsoleOutput("🔴 FAILURE: Expression evaluates to FALSE (No rows found)");
    } else {
        showConsoleOutput("🟢 SUCCESS: Input processed normally.");
    }
}

function runTimeSandbox() {
    const val = (document.getElementById('sb_time_input')?.value || '').trim();
    const btn = document.getElementById('sb_time_btn');
    const loader = document.getElementById('sb_time_loader');

    if (!val) {
        showConsoleOutput("Please enter execution search name.", true);
        return;
    }

    const cleaned = val.toLowerCase();
    const isSleep = cleaned.includes("randomblob") || cleaned.includes("sleep");

    if (isSleep) {
        // Trigger simulated delay load
        if (btn) btn.disabled = true;
        if (loader) loader.style.display = 'block';
        showConsoleOutput("Executing timing queries...");

        setTimeout(() => {
            if (btn) btn.disabled = false;
            if (loader) loader.style.display = 'none';
            showConsoleOutput(`<strong>🟢 QUERY TIME COMPLETED</strong><br>
Server latency: <strong>2150 ms</strong> (Threshold exceeded!)<br><br>
🏆 <strong>Challenge Flag Dumped:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{blind_time_delay_392}</code>`);
            unlockCompleteLabButton();
        }, 2000);
    } else {
        showConsoleOutput(`Query OK. Execution time: <strong>12 ms</strong>.<br>
Rows fetched: 0.`);
    }
}

function runOrderSandbox() {
    const val = (document.getElementById('sb_order_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Please enter sort column expression.", true);
        return;
    }

    const cleaned = val.toLowerCase();
    const isSortInj = cleaned.includes("case") && (cleaned.includes("when") || cleaned.includes("then"));

    if (isSortInj) {
        showConsoleOutput(`<strong>🟢 SORT LOGIC PARSED SUCCESSFULLY</strong><br>
Ordering returned dynamically based on case evaluation.<br><br>
🏆 <strong>Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{order_by_sort_389}</code>`);
        unlockCompleteLabButton();
    } else if (cleaned === "price" || cleaned === "name") {
        showConsoleOutput(`Sorting elements by column: <code>${val}</code><br>
Rows returned successfully.`);
    } else {
        showConsoleOutput(`Sorting failed: column <code>${val}</code> does not exist.`, true);
    }
}

function runSearchSandbox() {
    const val = (document.getElementById('sb_search_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Please enter catalog tags.", true);
        return;
    }

    const cleaned = val.toLowerCase();
    const isBypass = cleaned.includes("%' or secret") || cleaned.includes("%' or 1=1");

    if (isBypass) {
        showConsoleOutput(`<strong>🟢 Wildcard parameters bypassed!</strong><br>
Dumping private catalog details:<br><br>
🏆 <strong>Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{wildcard_leak_552}</code>`);
        unlockCompleteLabButton();
    } else {
        showConsoleOutput(`Query OK. Active filters matched tag: "${val}".<br>
Results: 0.`);
    }
}

function runNumericSandbox() {
    const val = (document.getElementById('sb_num_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Please enter integer ID.", true);
        return;
    }

    const cleaned = val.toLowerCase();
    
    // Check bypass without single quotes
    const isBypass = cleaned.includes("or 1=1") || cleaned.includes("or true");
    const containsQuotes = val.includes("'") || val.includes('"');

    if (containsQuotes) {
        showConsoleOutput("Bypass failed. The search engine detected quotes and escaped them automatically.", true);
    } else if (isBypass) {
        showConsoleOutput(`<strong>🟢 NUMERIC LOGIC BYPASSED WITHOUT QUOTES!</strong><br>
Dumped product inventories:<br><br>
🏆 <strong>Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{numeric_no_quotes_283}</code>`);
        unlockCompleteLabButton();
    } else {
        showConsoleOutput(`Query OK: SELECT * FROM products WHERE id = ${val};<br>
No items matched.`);
    }
}

function runCookieSandbox() {
    const val = (document.getElementById('sb_cookie_input')?.value || '').trim();

    if (!val) {
        showConsoleOutput("Cookie value cannot be empty.", true);
        return;
    }

    const cleaned = val.toLowerCase();
    const isBypass = cleaned.includes("' or role='admin") || cleaned.includes("' or 1=1");

    if (isBypass) {
        showConsoleOutput(`<strong>🍪 COOKIE BYPASS SUCCESS!</strong><br>
Session Hijacked! Logged in as role: <strong>admin</strong><br><br>
🏆 <strong>Session Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{cookie_injector_913}</code>`);
        unlockCompleteLabButton();
    } else {
        showConsoleOutput(`Session validated successfully. User: <strong>guest</strong>.<br>
Welcome to the Guest directory dashboard.`);
    }
}

function runSecureCodeChallengeSandbox() {
    const selected = document.querySelector('input[name="secure_opt"]:checked')?.value;

    if (!selected) {
        showConsoleOutput("Please select a code block option.", true);
        return;
    }

    if (selected === "opt2") {
        showConsoleOutput(`<strong>🛡️ CODE EXCELLENT! Correct Option Selected!</strong><br>
The query uses <code>?</code> placeholders and binds the username variable as a parameters list tuple, which precompiles query structures safely.<br><br>
🏆 <strong>Graduation Flag:</strong> <code style="color:var(--neon-green); font-weight:bold;">FLAG{parameterization_master_2026}</code>`);
        unlockCompleteLabButton();
    } else {
        showConsoleOutput("Incorrect syntax choice. This snippet remains vulnerable to SQL string injection commands.", true);
    }
}

// Initializing UI components on dashboard page load
document.addEventListener('DOMContentLoaded', () => {
    // Bind search and filter events
    const searchBar = document.getElementById('labSearchInput');
    searchBar?.addEventListener('input', renderPortalGrid);

    // Initial renders
    updateProgressDashboard();
    renderPortalGrid();
});
