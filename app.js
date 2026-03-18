document.addEventListener('DOMContentLoaded', () => {
    // Current year for footer
    document.getElementById('year').textContent = new Date().getFullYear();

    const domainInput = document.getElementById('domainInput');
    const scanBtn = document.getElementById('scanBtn');
    const errorMsg = document.getElementById('errorMsg');
    
    const loadingSection = document.getElementById('loadingSection');
    const resultsSection = document.getElementById('resultsSection');
    
    const loaderTextList = document.getElementById('loaderTextList');
    const progressBar = document.getElementById('progressBar');
    
    const btnExportPdf = document.getElementById('btnExportPdf');
    
    // Tab switching logic
    const tabs = document.querySelectorAll('.tab-btn');
    const tabContents = document.querySelectorAll('.tab-content');

    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            // Remove active class from all tabs
            tabs.forEach(t => t.classList.remove('active'));
            // Hide all tab contents
            tabContents.forEach(c => c.classList.add('hidden'));
            
            // Add active class to clicked tab
            tab.classList.add('active');
            // Show corresponding content
            const contentId = tab.getAttribute('data-tab');
            document.getElementById(contentId).classList.remove('hidden');
        });
    });

    // Handle scan start
    scanBtn.addEventListener('click', startScan);
    domainInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') startScan();
    });

    function isValidDomain(domain) {
        // Basic regex for domain validation
        const regex = /^[a-zA-Z0-9][a-zA-Z0-9-]{1,61}[a-zA-Z0-9]\.[a-zA-Z]{2,}$/;
        return regex.test(domain);
    }

    async function startScan() {
        const targetDomain = domainInput.value.trim().toLowerCase();
        if (!targetDomain || !isValidDomain(targetDomain)) {
            errorMsg.classList.remove('hidden');
            return;
        }
        
        errorMsg.classList.add('hidden');
        document.querySelector('.scan-section').classList.add('hidden');
        resultsSection.classList.add('hidden');
        loadingSection.classList.remove('hidden');
        
        // Simulating the multi-layered analysis steps
        const steps = [
            "[*] Initializing analysis engine...",
            `[*] Target locked: ${targetDomain}`,
            "[*] Performing passive DNS querying...",
            "[*] Discovering subdomains via public certificate logs...",
            "[*] Fuzzing for active subdomains...",
            "[*] Verifying SMTP servers and email DNS records (SPF/DKIM/DMARC)...",
            "[*] Scraping exposed endpoints for JavaScript files...",
            "[*] Running pattern-matching algorithms for API keys & credentials...",
            "[*] Aggregating and classifying threat vectors...",
            "[+] Analysis complete."
        ];

        loaderTextList.innerHTML = '';
        progressBar.style.width = '0%';

        for (let i = 0; i < steps.length; i++) {
            await simulateDelay(600 + Math.random() * 800);
            
            const li = document.createElement('li');
            li.textContent = steps[i];
            
            // Highlight specific lines
            if(steps[i].includes("[+]")) li.style.color = "var(--success)";
            if(steps[i].includes("locked")) li.style.color = "var(--accent)";
            
            loaderTextList.appendChild(li);
            
            // Scroll to bottom
            const ulElement = loaderTextList.parentElement;
            ulElement.scrollTop = ulElement.scrollHeight;
            
            progressBar.style.width = `${((i + 1) / steps.length) * 100}%`;
        }

        await simulateDelay(500);
        showResults(targetDomain);
    }

    function simulateDelay(ms) {
        return new Promise(resolve => setTimeout(resolve, ms));
    }

    function showResults(domain) {
        loadingSection.classList.add('hidden');
        resultsSection.classList.remove('hidden');
        
        // Populate header
        document.getElementById('targetDomainDisplay').textContent = domain;
        const now = new Date();
        document.getElementById('scanDateDisplay').textContent = `Assessed on ${now.toLocaleDateString()} at ${now.toLocaleTimeString()}`;

        // Generate synthetic mock data based on domain
        const mockData = generateMockData(domain);
        
        // Update stats
        document.getElementById('statSubdomains').textContent = mockData.subdomains.length;
        document.getElementById('statEmailRisks').textContent = mockData.emailRiskCount;
        document.getElementById('statExposures').textContent = mockData.exposures.length;
        
        // Populate tables and cards
        populateSubdomains(mockData.subdomains);
        populateEmailSecurity(mockData.emailSecurity);
        populateExposures(mockData.exposures);
    }

    function generateMockData(domain) {
        // Realistic synthetic data generation
        const subdomains = [
            { name: `www.${domain}`, ip: '104.21.5.122', server: 'Cloudflare', status: parseInt(Math.random() * 10) > 8 ? 403 : 200 },
            { name: `api.${domain}`, ip: '34.201.32.14', server: 'AWS EC2', status: 200 },
            { name: `dev.${domain}`, ip: '192.168.1.1', server: 'Nginx/1.18.0', status: 401 },
            { name: `staging.${domain}`, ip: '13.235.12.9', server: 'Apache/2.4', status: 200 },
            { name: `VPN.${domain}`, ip: '45.76.12.98', server: 'OpenVPN', status: 403 }
        ];

        // Randomize count to look reactive
        const emailOptions = [
            {
                spf: { value: '"v=spf1 include:_spf.google.com ~all"', isSecure: true },
                dmarc: { value: 'No DMARC record found', isSecure: false },
                dkim: { value: 'Misconfigured (Syntax Error)', isSecure: false }
            },
            {
                spf: { value: '"v=spf1 a mx ?all"', isSecure: false },
                dmarc: { value: '"v=DMARC1; p=none;"', isSecure: false },
                dkim: { value: 'Configured Correctly', isSecure: true }
            }
        ];
        
        const selectedEmail = emailOptions[Math.floor(Math.random() * emailOptions.length)];
        let emailRiskCount = (!selectedEmail.spf.isSecure ? 1:0) + (!selectedEmail.dmarc.isSecure ? 1:0) + (!selectedEmail.dkim.isSecure ? 1:0);

        const exposures = [
            { path: `https://api.${domain}/v1/users`, type: 'Internal Metadata Leaked', snippet: '{"internal_db":"postgres://user:pass@db:5432..."}', severity: 'Critical' },
            { path: `https://www.${domain}/assets/js/main.bundle.js`, type: 'Hardcoded API Key', snippet: 'const stripe_key = "pk_test_51Iq..."', severity: 'High' },
            { path: `https://dev.${domain}/.env.backup`, type: 'Exposed Env File', snippet: 'AWS_ACCESS_KEY_ID=AKIAIOSFODNN7...', severity: 'Critical' },
            { path: `https://staging.${domain}/api/graphql`, type: 'Introspection Enabled', snippet: 'schema { query: Query mutation: Mutation }', severity: 'Medium' }
        ];

        // Shuffle exposures and pick a few randomly
        const finalExposures = exposures.sort(() => 0.5 - Math.random()).slice(0, Math.floor(Math.random() * 3) + 1);

        return { subdomains, emailRiskCount, emailSecurity: selectedEmail, exposures: finalExposures };
    }

    function populateSubdomains(subdomains) {
        const tbody = document.querySelector('#subdomainTable tbody');
        tbody.innerHTML = '';
        
        subdomains.forEach(sub => {
            let statusBadge = '';
            if (sub.status === 200) statusBadge = `<span class="badge badge-success">200 OK</span>`;
            else if (sub.status === 403) statusBadge = `<span class="badge badge-warning">403 Forbidden</span>`;
            else if (sub.status === 401) statusBadge = `<span class="badge badge-danger">401 Auth Req</span>`;
            else statusBadge = `<span class="badge badge-neutral">${sub.status}</span>`;

            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><strong>${sub.name}</strong></td>
                <td><span class="code-snippet" style="color:var(--text-main); border:none; padding:0;">${sub.ip}</span></td>
                <td>${sub.server}</td>
                <td>${statusBadge}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    function populateEmailSecurity(emailSec) {
        const container = document.getElementById('emailSecurityCards');
        container.innerHTML = '';

        const records = [
            { title: 'SPF Record', tooltip: 'Sender Policy Framework', data: emailSec.spf },
            { title: 'DMARC Record', tooltip: 'Domain-based Message Authentication', data: emailSec.dmarc },
            { title: 'DKIM Record', tooltip: 'DomainKeys Identified Mail', data: emailSec.dkim }
        ];

        records.forEach(rec => {
            const icon = rec.data.isSecure ? `<i class="fa-solid fa-check-circle warning" style="color:var(--success)"></i>` : `<i class="fa-solid fa-triangle-exclamation danger"></i>`;
            const statusMsg = rec.data.isSecure ? `<span style="color:var(--success)">Secure</span>` : `<span style="color:var(--danger)">Vulnerable / Misconfigured</span>`;
            
            const card = document.createElement('div');
            card.className = 'record-card';
            card.innerHTML = `
                <div class="record-header">
                    <h4>${rec.title}</h4>
                    <span title="${rec.tooltip}"><i class="fa-regular fa-circle-question" style="color:var(--text-muted)"></i></span>
                </div>
                <div class="record-value">${rec.data.value}</div>
                <div class="record-status">
                    ${icon} ${statusMsg}
                </div>
            `;
            container.appendChild(card);
        });
    }

    function populateExposures(exposures) {
        const tbody = document.querySelector('#exposureTable tbody');
        tbody.innerHTML = '';
        
        if (exposures.length === 0) {
            const tr = document.createElement('tr');
            tr.innerHTML = `<td colspan="4" style="text-align:center; color:var(--text-muted);">No sensitive exposures found based on active scans.</td>`;
            tbody.appendChild(tr);
            return;
        }
        
        exposures.forEach(exp => {
            let severityBadge = '';
            if (exp.severity === 'Critical') severityBadge = `<span class="badge badge-danger">Critical</span>`;
            else if (exp.severity === 'High') severityBadge = `<span class="badge badge-warning" style="background:rgba(239,68,68,0.5); color:#fff;">High</span>`;
            else severityBadge = `<span class="badge badge-warning">Medium</span>`;

            const tr = document.createElement('tr');
            tr.innerHTML = `
                <td><span style="word-break: break-all;">${exp.path}</span></td>
                <td><strong>${exp.type}</strong></td>
                <td><span class="code-snippet">${escapeHtml(exp.snippet)}</span></td>
                <td>${severityBadge}</td>
            `;
            tbody.appendChild(tr);
        });
    }

    function escapeHtml(unsafe) {
        return unsafe
             .replace(/&/g, "&amp;")
             .replace(/</g, "&lt;")
             .replace(/>/g, "&gt;")
             .replace(/"/g, "&quot;")
             .replace(/'/g, "&#039;");
    }

    // PDF Export functionality utilizing html2pdf
    btnExportPdf.addEventListener('click', () => {
        // Force all tabs to display logic for print context handled by CSS.
        // Wait, html2pdf requires standard display rules. We will temporarily remove 'hidden' class 
        // from all tab-content blocks right before converting, then restore them.
        
        const element = document.getElementById('report-container');
        
        // Prepare DOM for PDF
        const tabContents = document.querySelectorAll('.tab-content');
        tabContents.forEach(c => c.classList.remove('hidden'));
        
        // Hide UI buttons 
        document.querySelectorAll('.hide-on-print').forEach(el => el.classList.add('hidden'));

        // Options for PDF
        const filename = `Security_Report_${document.getElementById('targetDomainDisplay').textContent}.pdf`;
        const opt = {
            margin:       10,
            filename:     filename,
            image:        { type: 'jpeg', quality: 0.98 },
            html2canvas:  { scale: 2, useCORS: true, letterRendering: true },
            jsPDF:        { unit: 'mm', format: 'a4', orientation: 'portrait' }
        };

        // Generate PDF
        html2pdf().set(opt).from(element).save().then(() => {
            // Restore UI state
            document.querySelectorAll('.hide-on-print').forEach(el => el.classList.remove('hidden'));
            
            // Restore tab visibility states 
            // the active tab should remain active
            const activeTabId = document.querySelector('.tab-btn.active').getAttribute('data-tab');
            tabContents.forEach(c => {
                if(c.id !== activeTabId) {
                    c.classList.add('hidden');
                }
            });
        });
    });
});
