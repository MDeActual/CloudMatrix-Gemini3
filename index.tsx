

import { GoogleGenAI, LiveServerMessage, Modality, Blob as GenAIBlob, Type } from "@google/genai";

// Fix for "Cannot find name 'Chart'" error
declare var Chart: any;

// Initialize AI Client
// NOTE: In a PRODUCTION environment adhering to Microsoft Security Best Practices, 
// this initialization would happen on a Node.js Azure Function, not the client.
const ai = new GoogleGenAI({ apiKey: process.env.API_KEY });

// --- DOM Elements ---
const domainInput = document.getElementById('domain-input') as HTMLInputElement;
const scanBtn = document.getElementById('scan-btn');
const scanResult = document.getElementById('scanner-result');
const scanMetrics = document.getElementById('scan-metrics');
const scanSpinner = document.getElementById('scan-spinner');
const scanStatus = document.getElementById('scan-status');
const aiInsightText = document.getElementById('ai-scan-insight');
const purviewTag = document.getElementById('purview-tag');
const geoTag = document.getElementById('geo-tag');

// MS Login Elements
const msLoginBtn = document.getElementById('ms-login-btn');
const connectTenantBtn = document.getElementById('connect-tenant-btn'); 
const mainHero = document.getElementById('main-hero');
const secureDashboard = document.getElementById('secure-score-dashboard');
const closeDashboardBtn = document.getElementById('close-dashboard');
const actionList = document.getElementById('action-list');
const secureScoreCanvas = document.getElementById('secureScoreChart') as HTMLCanvasElement;
const complianceContainer = document.getElementById('compliance-container');
const threatFeedContainer = document.getElementById('threat-feed-container');
const threatSourcesContainer = document.getElementById('threat-sources');
const scoreTrendCanvas = document.getElementById('scoreTrendChart') as HTMLCanvasElement;

// Compliance Roadmap Elements
const btnGenPlan = document.getElementById('btn-gen-plan');
const compModal = document.getElementById('compliance-modal');
const closeCompModal = document.getElementById('close-comp-modal');
const compContent = document.getElementById('comp-plan-content');

// Compliance Framework Elements (New)
const btnAddFramework = document.getElementById('btn-add-framework');
const frameworkInput = document.getElementById('framework-input') as HTMLInputElement;

// ROI Elements
const roiBtn = document.getElementById('calc-roi-btn');
const empCountInput = document.getElementById('emp-count') as HTMLInputElement;
const legacySpendInput = document.getElementById('legacy-spend') as HTMLInputElement;
const roiChartCanvas = document.getElementById('roiChart') as HTMLCanvasElement;
const roiPercentDisplay = document.getElementById('roi-percent');
const roiAiBox = document.getElementById('roi-ai-box');
const roiAiText = document.getElementById('roi-ai-text');

const aiTrigger = document.getElementById('ai-trigger');
const aiWindow = document.getElementById('ai-window');
const closeAgent = document.querySelector('.close-agent');
const chatInput = document.getElementById('chat-input') as HTMLInputElement;
const sendChatBtn = document.getElementById('send-chat');
const chatHistory = document.getElementById('chat-history');

// New Chat Elements
const btnGenToggle = document.getElementById('btn-gen-toggle');
const genSizeSelect = document.getElementById('gen-size-select') as HTMLSelectElement;
const btnImageUpload = document.getElementById('btn-image-upload');
const imageInput = document.getElementById('image-input') as HTMLInputElement;
const btnMic = document.getElementById('btn-mic');
const btnLiveCall = document.getElementById('btn-live-call');
const agentStatus = document.getElementById('agent-status');


// Provisioning Modal Elements
const planButtons = document.querySelectorAll('.plan-select');
const provisionModal = document.getElementById('provision-modal');
const closeModal = document.getElementById('close-modal');
const selectedPlanName = document.getElementById('selected-plan-name');
const confirmPaymentBtn = document.getElementById('confirm-payment');
const viewPayment = document.getElementById('view-payment');
const viewProvisioning = document.getElementById('view-provisioning');
const viewSuccess = document.getElementById('view-success');
const steps = {
    1: document.getElementById('step-1'),
    2: document.getElementById('step-2'),
    3: document.getElementById('step-3')
};
const termLines = [
    document.getElementById('term-line-1'),
    document.getElementById('term-line-2'),
    document.getElementById('term-line-3'),
    document.getElementById('term-line-4')
];

// Visual Framework Generator Elements
const btnVisualizeFramework = document.getElementById('btn-visualize-framework');
const frameworkVisualContainer = document.getElementById('framework-visual-container');
const frameworkImageOutput = document.getElementById('framework-image-output');


// --- CHART.JS Instances ---
let roiChart: any = null;
let scoreChart: any = null;
let trendChart: any = null;

// --- Compliance Data Configuration ---
// To add a new framework, simply add an object to this array.
// This follows the "Strategy Pattern" for extensibility.
interface ComplianceFramework {
    name: string;
    score: number;
    url?: string; // Optional link to legislation
    region?: string;
}

let complianceFrameworks: ComplianceFramework[] = [
    { name: "CIS v8", score: 82 },
    { name: "NIST CSF", score: 75 },
    { name: "ISO 27001", score: 68 },
    { name: "GDPR (EU)", score: 90 },
    // Canadian Specific Frameworks
    { name: "PIPEDA", score: 55, url: "https://laws-lois.justice.gc.ca/eng/acts/p-8.6/FullText.html", region: "CA" },
    { name: "Quebec Law 25", score: 45, url: "https://www.cai.gouv.qc.ca/uploads/pdfs/CAI_GU_Responsabilites_Entreprises.pdf", region: "QC" },
    { name: "PHIPA (Health)", score: 50, region: "ON" },
    { name: "PCI DSS", score: 60 }
];

const renderCompliance = () => {
    if (!complianceContainer) return;
    complianceContainer.innerHTML = '';
    
    complianceFrameworks.forEach(fw => {
        // Determine color based on risk thresholds
        const color = fw.score >= 80 ? 'var(--success)' : (fw.score >= 50 ? 'var(--warning)' : 'var(--danger)');
        
        // Link generation
        const nameLabel = fw.url 
            ? `<a href="${fw.url}" target="_blank" class="comp-link" title="View Official Legislation">${fw.name} ↗</a>` 
            : `<span>${fw.name}</span>`;
            
        const regionBadge = fw.region ? `<span style="font-size:0.7rem; opacity:0.7; margin-right:4px">[${fw.region}]</span>` : '';

        const html = `
            <div class="comp-row">
                ${regionBadge}
                ${nameLabel}
                <div class="comp-bar-bg"><div class="comp-bar-fill" style="width: ${fw.score}%; background: ${color};"></div></div>
                <span class="comp-val">${fw.score}%</span>
            </div>
        `;
        complianceContainer.insertAdjacentHTML('beforeend', html);
    });
};

// --- Helper: AI PII Masking (The Safeguard) ---
// This function simulates a backend middleware that would sanitize inputs 
// BEFORE they reach the LLM or any logging system.
const maskWithAI = async (text: string) => {
    try {
        // Use Lite for fast masking
        const response = await ai.models.generateContent({
            model: 'gemini-2.5-flash-lite',
            contents: {
                parts: [
                    { text: `System Role: You are a Data Loss Prevention (DLP) engine adhering to Quebec Law 25.
                    Task: Redact PII (Emails, Names, Phones, IPs, Credit Cards) from the user input below.
                    Output: Return ONLY the redacted string with '██████' placeholders. No intro/outro.` },
                    { text: text }
                ]
            }
        });
        return response.text.trim();
    } catch (e) {
        console.error("Masking error", e);
        return text; // Fail-open (return original) only in this demo. Production should Fail-closed.
    }
};

// --- NEW: Threat Intelligence Feed with Search Grounding ---
const renderThreatFeed = async (industry: string = "Financial Services") => {
    if (!threatFeedContainer) return;
    
    threatFeedContainer.innerHTML = `
        <div style="display:flex; flex-direction:column; align-items:center; padding:1rem;">
             <div class="spinner" style="width:20px; height:20px; margin-bottom:0.5rem;"></div>
             <p class="micro-text">Scanning Global Threat Vectors for ${industry}...</p>
        </div>
    `;
    if (threatSourcesContainer) threatSourcesContainer.innerHTML = '';

    try {
        // Updated to use Search Grounding
        const response = await ai.models.generateContent({
            model: 'gemini-2.5-flash',
            contents: `Search for 3 significant cybersecurity threats or vulnerabilities affecting the '${industry}' industry in the last 7 days.
            
            Return a JSON array with these EXACT fields: 
            [{ "headline": "Short Title", "severity": "Critical|High|Medium", "type": "Ransomware|Phishing|DDoS|Vulnerability" }]
            
            Do NOT include markdown formatting like \`\`\`json. Just the raw JSON.`,
            config: {
                tools: [{ googleSearch: {} }]
            }
        });

        const rawText = response.text.replace(/```json|```/g, '').trim();
        let threats;
        try {
             threats = JSON.parse(rawText);
        } catch (jsonError) {
            // Fallback if search adds too much conversational text
            threats = [
                { headline: "Search Parsing Error - Check Live Logs", severity: "Medium", type: "System" }
            ];
            console.warn("JSON Parse failed, raw text:", rawText);
        }

        threatFeedContainer.innerHTML = '';
        threats.forEach((t: any) => {
            const severityColor = t.severity === 'Critical' ? 'var(--danger)' : (t.severity === 'High' ? 'var(--warning)' : 'var(--primary)');
            const icon = t.severity === 'Critical' ? '☠️' : (t.severity === 'High' ? '🛑' : '⚠️');
            
            const html = `
                <div class="threat-feed-item">
                    <div class="feed-icon-box" style="border:1px solid ${severityColor}; color:${severityColor}">
                         ${icon}
                    </div>
                    <div class="feed-content">
                        <div class="feed-header">
                             <span class="feed-severity" style="background:${severityColor}22; color:${severityColor}">${t.severity}</span>
                             <span class="feed-time">Recently Detected</span>
                        </div>
                        <p class="feed-title">${t.headline}</p>
                    </div>
                </div>
            `;
            threatFeedContainer.insertAdjacentHTML('beforeend', html);
        });

        // Process Grounding Metadata for Sources
        const groundingChunks = response.candidates?.[0]?.groundingMetadata?.groundingChunks;
        if (groundingChunks && threatSourcesContainer) {
            let sourcesHtml = '<strong>Sources: </strong>';
            groundingChunks.forEach((chunk: any, index: number) => {
                if (chunk.web?.uri && chunk.web?.title) {
                    sourcesHtml += `<a href="${chunk.web.uri}" target="_blank" style="color:var(--accent); margin-right:8px; text-decoration:underline;">${chunk.web.title}</a>`;
                }
            });
            threatSourcesContainer.innerHTML = sourcesHtml;
        }

    } catch (e) {
        console.error("Threat Intel Error", e);
        threatFeedContainer.innerHTML = `<p class="micro-text error" style="padding:1rem;">Unable to fetch live feed. Check API connection.</p>`;
    }
};


// --- NEW: Law 25 Plan Generator ---
btnGenPlan?.addEventListener('click', async () => {
    compModal?.classList.remove('hidden');
    if(compContent) compContent.innerHTML = `<div style="text-align:center; padding: 2rem;"><div class="spinner" style="margin: 0 auto; margin-bottom:1rem"></div><p>Consulting AI Legal Architect...</p></div>`;

    try {
        // Prompt explicitly mandates the Backend-for-Frontend architecture
        const response = await ai.models.generateContent({
            model: 'gemini-2.5-flash',
            contents: `You are a Senior Cloud Security Architect specializing in Canadian Privacy Laws (PIPEDA & Quebec Law 25). 
            The user has requested a remediation plan.
            
            CRITICAL CONTEXT: The user is currently viewing a "Frontend Prototype".
            
            Generate a strict "Production Infrastructure Migration Roadmap" to achieve compliance.
            
            REQUIRED ITEMS:
            1. **Identity**: Enforce MFA via Entra ID (Microsoft Graph).
            2. **Architecture**: Deploy **Azure API Management** (APIM) as the secure gateway.
            3. **Secret Management**: Move all AI logic to Azure Functions (Node.js) and store keys in **Azure Key Vault**. NEVER in the frontend.
            4. **Data Residency**: Ensure all Resources are pinned to 'Canada Central'.
            5. **Governance**: Enable Microsoft Purview for auto-labeling PII.
            
            Format as an HTML list (<ul> with <li>). Use <strong> for titles. No markdown.`
        });

        if(compContent) compContent.innerHTML = response.text;
    } catch(e) {
        console.error(e);
        if(compContent) compContent.innerHTML = "<p>Error generating plan. Please try again.</p>";
    }
});

closeCompModal?.addEventListener('click', () => {
    compModal?.classList.add('hidden');
});

// --- NEW: Dynamic Compliance Framework Add ---
btnAddFramework?.addEventListener('click', async () => {
    const input = frameworkInput.value;
    if (!input) return;

    const originalText = btnAddFramework.innerText;
    btnAddFramework.innerHTML = `<div class="spinner-sm"></div>`;
    
    try {
        const response = await ai.models.generateContent({
            model: 'gemini-2.5-flash',
            contents: `User Input: "${input}".
            Context: The user is managing IT security. 
            Task: Identify 1-3 compliance frameworks related to the input. 
            If the input is an industry (e.g. "Health"), suggest relevant ones (e.g. HIPAA).
            If it's a specific framework (e.g. "SOC 2"), provide it.
            
            Current Frameworks: ${JSON.stringify(complianceFrameworks.map(f => f.name))}
            Do NOT duplicate existing ones.
            
            Simulate a current compliance score (0-100) based on a typical "Medium Risk" tenant.
            `,
            config: {
                responseMimeType: "application/json",
                responseSchema: {
                    type: Type.ARRAY,
                    items: {
                        type: Type.OBJECT,
                        properties: {
                            name: { type: Type.STRING },
                            score: { type: Type.NUMBER },
                            region: { type: Type.STRING },
                            url: { type: Type.STRING }
                        },
                        required: ["name", "score"]
                    }
                }
            }
        });

        const newFrameworks = JSON.parse(response.text);
        
        if (Array.isArray(newFrameworks)) {
            newFrameworks.forEach(fw => {
                // Prevent duplicates
                if (!complianceFrameworks.some(e => e.name === fw.name)) {
                    complianceFrameworks.push(fw);
                }
            });
            renderCompliance();
            frameworkInput.value = '';
        }
    } catch (e) {
        console.error("Framework Add Error", e);
    } finally {
        btnAddFramework.innerText = originalText;
    }
});

// --- NEW: Visual Framework Generator (Infographic) ---
btnVisualizeFramework?.addEventListener('click', async () => {
    // Check API Key first
    const hasKey = await (window as any).aistudio.hasSelectedApiKey();
    if (!hasKey) {
        await (window as any).aistudio.openSelectKey();
        return;
    }

    if (!frameworkVisualContainer || !frameworkImageOutput || !btnVisualizeFramework) return;
    
    frameworkVisualContainer.classList.remove('hidden');
    frameworkImageOutput.innerHTML = `<div style="display:flex; flex-direction:column; align-items:center; padding:2rem;"><div class="spinner"></div><p style="margin-top:1rem;">Designing your Security Infographic...</p></div>`;
    
    const originalBtnText = btnVisualizeFramework.innerText;
    btnVisualizeFramework.innerText = "Generating...";
    btnVisualizeFramework.setAttribute('disabled', 'true');

    try {
        // Create fresh instance with selected key
        const genAi = new GoogleGenAI({ apiKey: process.env.API_KEY });
        
        const prompt = `Create a futuristic, high-tech isometric infographic for a 5-step Cybersecurity Roadmap.
        
        Steps to visualize in a connected pipeline:
        1. Discovery (Magnifying glass icon) - "Visibility"
        2. Identity (Shield icon) - "Access Control"
        3. Devices (Laptop icon) - "Endpoint Protection"
        4. Defense (Radar icon) - "24/7 SOC"
        5. AI Governance (Brain icon) - "Data Safety"
        
        Style: Neon Cyan and Blue colors on a dark background. Sleek, professional, 3D elements.
        `;

        const response = await genAi.models.generateContent({
            model: 'gemini-3-pro-image-preview',
            contents: { parts: [{ text: prompt }] },
            config: {
                imageConfig: {
                    imageSize: "1K",
                    aspectRatio: "16:9"
                }
            }
        });

        let imgFound = false;
        if (response.candidates?.[0]?.content?.parts) {
            for (const part of response.candidates[0].content.parts) {
                if (part.inlineData) {
                    imgFound = true;
                    const base64 = part.inlineData.data;
                    const mime = part.inlineData.mimeType;
                    frameworkImageOutput.innerHTML = `
                        <img src="data:${mime};base64,${base64}" style="width: 100%; border-radius: 8px; box-shadow: 0 4px 20px rgba(0,0,0,0.4);" alt="Security Framework Infographic">
                        <a href="data:${mime};base64,${base64}" download="Security_Framework.png" class="btn btn-primary btn-sm" style="margin-top:1rem;">Download Infographic</a>
                    `;
                }
            }
        }

        if (!imgFound) {
            frameworkImageOutput.innerHTML = `<p class="error">Image generation unavailable at this moment.</p>`;
        }

    } catch (e) {
        console.error("Image Gen Error", e);
        frameworkImageOutput.innerHTML = `<p>Error generating image. Please ensure you have selected a valid API key.</p>`;
    } finally {
        btnVisualizeFramework.innerText = originalBtnText;
        btnVisualizeFramework.removeAttribute('disabled');
    }
});


// --- 1. MS Entra ID Login (Lead Magnet) ---
const handleLogin = async (btn: HTMLElement | null) => {
    if (!btn) return;
    const originalText = btn.innerHTML;
    btn.innerHTML = `<div class="spinner" style="width:16px;height:16px;border-top-color:white;"></div> Connecting to Graph...`;
    
    await new Promise(r => setTimeout(r, 2000));

    mainHero?.classList.add('hidden');
    secureDashboard?.classList.remove('hidden');
    btn.innerHTML = originalText;

    renderSecureScore(42); 
    renderTrendChart(); 
    renderCompliance();
    renderThreatFeed(); // Trigger AI Threat Intel with Search Grounding
    
    if (actionList) {
        actionList.innerHTML = `
            <div class="action-item">
                <div class="action-text">
                    <h5>Turn on MFA for all admins</h5>
                    <span class="action-impact">+8 Points</span>
                </div>
                <button class="action-fix-btn">Fix It</button>
            </div>
            <div class="action-item">
                <div class="action-text">
                    <h5>Block Legacy Authentication</h5>
                    <span class="action-impact">+6 Points</span>
                </div>
                <button class="action-fix-btn">Fix It</button>
            </div>
            <div class="action-item">
                <div class="action-text">
                    <h5>Register all users for SSPR</h5>
                    <span class="action-impact">+3 Points</span>
                </div>
                <button class="action-fix-btn">Fix It</button>
            </div>
        `;
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
};

msLoginBtn?.addEventListener('click', () => handleLogin(msLoginBtn));
connectTenantBtn?.addEventListener('click', () => {
    alert("Triggering MSAL Auth Flow (Simulated)");
});

closeDashboardBtn?.addEventListener('click', () => {
    mainHero?.classList.remove('hidden');
    secureDashboard?.classList.add('hidden');
});

function renderSecureScore(score: number) {
    if (scoreChart) scoreChart.destroy();
    
    scoreChart = new Chart(secureScoreCanvas, {
        type: 'doughnut',
        data: {
            labels: ['Score', 'Gap'],
            datasets: [{
                data: [score, 100 - score],
                backgroundColor: ['#ef4444', 'rgba(255,255,255,0.1)'],
                borderWidth: 0,
                circumference: 180,
                rotation: 270,
                cutout: '80%'
            }]
        },
        options: {
            responsive: true,
            plugins: { legend: { display: false }, tooltip: { enabled: false } },
            maintainAspectRatio: false
        }
    });
}

// NEW: Trend Chart Rendering
const renderTrendChart = () => {
    if (!scoreTrendCanvas) return;
    if (trendChart) trendChart.destroy();

    // Mock 30-day history
    const data = [30, 30, 31, 32, 31, 33, 34, 34, 35, 35, 34, 36, 37, 38, 38, 39, 37, 36, 36, 38, 39, 40, 40, 41, 42, 42, 41, 42, 42, 42];
    const labels = Array.from({length: 30}, (_, i) => `Day ${i+1}`);

    trendChart = new Chart(scoreTrendCanvas, {
        type: 'line',
        data: {
            labels: labels,
            datasets: [{
                label: 'Secure Score',
                data: data,
                borderColor: '#10b981', // Success green
                backgroundColor: (context: any) => {
                    const ctx = context.chart.ctx;
                    const gradient = ctx.createLinearGradient(0, 0, 0, 250);
                    gradient.addColorStop(0, 'rgba(16, 185, 129, 0.5)');
                    gradient.addColorStop(1, 'rgba(16, 185, 129, 0.0)');
                    return gradient;
                },
                borderWidth: 2,
                fill: true,
                tension: 0.4, // Smooth curve
                pointRadius: 3,
                pointHoverRadius: 6,
                pointBackgroundColor: '#fff'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: { 
                    mode: 'index', 
                    intersect: false,
                    backgroundColor: 'rgba(15, 23, 42, 0.95)',
                    titleColor: '#fff',
                    bodyColor: '#ccc',
                    borderColor: 'rgba(255,255,255,0.1)',
                    borderWidth: 1,
                    displayColors: false,
                    callbacks: {
                        label: (context: any) => ` Score: ${context.parsed.y}/100`
                    }
                }
            },
            interaction: {
                mode: 'nearest',
                axis: 'x',
                intersect: false
            },
            scales: {
                y: {
                    beginAtZero: false,
                    min: 0,
                    max: 100,
                    grid: { color: 'rgba(255,255,255,0.05)' },
                    ticks: { color: '#94a3b8', stepSize: 20 }
                },
                x: {
                    grid: { display: false },
                    ticks: { display: false } // Clean look
                }
            }
        }
    });
};

// --- 2. Autonomous Security & Purview Scan ---
scanBtn?.addEventListener('click', async () => {
    const domain = domainInput.value;
    if (!domain) return;

    scanResult?.classList.remove('hidden');
    scanMetrics?.classList.add('hidden');
    if (scanStatus) scanStatus.innerText = `Analyzing digital footprint for ${domain}...`;
    
    await new Promise(r => setTimeout(r, 1500));
    if (scanStatus) scanStatus.innerText = "Tracing Purview Data Labels...";
    await new Promise(r => setTimeout(r, 1000));
    if (scanStatus) scanStatus.innerText = "Calculating AI GEO Sentiment...";
    await new Promise(r => setTimeout(r, 1500));
    
    try {
        // We explicitly request PII to demonstrate the masking capability
        // Use Lite for Fast Response
        const response = await ai.models.generateContent({
            model: 'gemini-2.5-flash-lite',
            contents: `Generate a fake security finding about exposed credentials for admin@${domain} and a credit card ending in 4242. Max 15 words.`,
        });

        // SECURITY STEP: Mask the generated text before displaying
        const maskedInsight = await maskWithAI(response.text);
        
        if (aiInsightText) {
            aiInsightText.innerHTML = `
                ${maskedInsight}
                <div class="privacy-shield-tag">
                    <span style="font-size:1.1em">🛡️</span> PII Redacted (Law 25)
                </div>
            `;
        }
    } catch (e) {
        console.error("AI Error", e);
        if(aiInsightText) aiInsightText.innerText = "Scan complete. Vulnerabilities detected.";
    }

    const isGood = Math.random() > 0.8; 
    if (purviewTag) {
        purviewTag.innerText = isGood ? "Protected" : "Labeling Missing";
        purviewTag.className = isGood ? "status-tag success" : "status-tag warning";
    }
    if (geoTag) {
        geoTag.innerText = isGood ? "Optimized" : "Data Exposed";
        geoTag.className = isGood ? "status-tag success" : "status-tag warning";
    }

    if (scanStatus) scanStatus.innerText = "AI & Security Scan Complete";
    scanSpinner?.classList.add('hidden');
    scanMetrics?.classList.remove('hidden');
});

// --- 3. Dynamic ROI Calculator ---
roiBtn?.addEventListener('click', async () => {
    const employees = parseInt(empCountInput.value) || 50;
    const currentSpend = parseInt(legacySpendInput.value) || 4000;
    
    const m365CostPerUser = 45; 
    const newMonthlySpend = employees * m365CostPerUser;
    const vendorConsolidationSavings = currentSpend - newMonthlySpend;
    const productivityGainValue = employees * 50 * 1.5 * 4;
    const automationValue = 2000 * 36;

    const threeYearBenefit = (vendorConsolidationSavings * 36) + (productivityGainValue * 36 * 0.5) + automationValue;
    const threeYearCost = newMonthlySpend * 36;
    const roi = Math.round(((threeYearBenefit - threeYearCost) / threeYearCost) * 100);
    const netSavings = threeYearBenefit - threeYearCost;

    if (roiPercentDisplay) roiPercentDisplay.innerText = `${roi}%`;

    if (roiChart) roiChart.destroy();
    
    roiChart = new Chart(roiChartCanvas, {
        type: 'bar',
        data: {
            labels: ['Legacy IT Cost', 'CloudMatrix Cost', 'Value Generated'],
            datasets: [{
                label: '3-Year Financial Impact',
                data: [currentSpend * 36, threeYearCost, automationValue],
                backgroundColor: ['#ef4444', '#0ea5e9', '#10b981'],
                borderWidth: 0,
                borderRadius: 6
            }]
        },
        options: {
            responsive: true,
            plugins: { legend: { display: false } },
            scales: {
                y: { beginAtZero: true, grid: { color: 'rgba(255,255,255,0.1)' }, ticks: { color: '#94a3b8' } },
                x: { grid: { display: false }, ticks: { color: '#94a3b8' } }
            }
        }
    });

    if (roiAiBox) roiAiBox.classList.remove('hidden');
    if (roiAiText) roiAiText.innerText = "Analyzing financial leverage opportunities...";

    try {
        const response = await ai.models.generateContent({
            model: 'gemini-2.5-flash',
            contents: `Act as a CFO. A company with ${employees} employees saved $${Math.round(netSavings).toLocaleString()}. Suggest ONE reinvestment strategy. Max 20 words.`
        });
        if (roiAiText) roiAiText.innerText = response.text;
    } catch (e) {
        if (roiAiText) roiAiText.innerText = "Reinvest savings into R&D.";
    }
});

// --- 4. Provisioning Simulation ---
planButtons.forEach(btn => {
    btn.addEventListener('click', (e: any) => {
        const plan = e.target.dataset.plan;
        if(selectedPlanName) selectedPlanName.innerText = `${plan} Plan`;
        provisionModal?.classList.remove('hidden');
        
        viewPayment?.classList.remove('hidden');
        viewProvisioning?.classList.add('hidden');
        viewSuccess?.classList.add('hidden');
        steps[1]?.classList.add('active');
        steps[2]?.classList.remove('active');
        steps[3]?.classList.remove('active');
    });
});

closeModal?.addEventListener('click', () => provisionModal?.classList.add('hidden'));

confirmPaymentBtn?.addEventListener('click', async () => {
    viewPayment?.classList.add('hidden');
    viewProvisioning?.classList.remove('hidden');
    steps[1]?.classList.remove('active');
    steps[2]?.classList.add('active');

    const commands = [
        "> Connecting to Tenant ID: 88f2...a1b2",
        "> Applying Purview DLP Policies (PIPEDA)...",
        "> Enforcing MFA Policy (Law 25)...",
        "> Activating 24/7 SOC Monitoring..."
    ];

    for (let i = 0; i < commands.length; i++) {
        if (termLines[i]) {
            termLines[i]!.innerText = commands[i];
            await new Promise(r => setTimeout(r, 1200));
        }
    }

    await new Promise(r => setTimeout(r, 800));
    viewProvisioning?.classList.add('hidden');
    viewSuccess?.classList.remove('hidden');
    steps[2]?.classList.remove('active');
    steps[3]?.classList.add('active');
});


// --- 5. AI Sales Agent & Chatbot (Gemini) ---
// Using gemini-3-pro-preview for intelligent chat
const chat = ai.chats.create({
    model: "gemini-3-pro-preview",
    history: [
        { 
            role: "user", 
            parts: [{ 
                text: `You are 'CloudMatrix Agent', a hybrid AI Managed Service Provider sales engineer.
                
                SECURITY ARCHITECTURE CONTEXT (IMPORTANT):
                - You are currently running in a FRONTEND PROTOTYPE environment.
                - You MUST acknowledge that for strictly compliant production environments, the AI logic must move to a Backend-for-Frontend (BFF) pattern using Azure API Management and Azure Key Vault.
                
                Your Core Directives:
                1. **Efficiency & Reassurance**: You resolve 90% of routine IT issues instantly (e.g., password resets, software installs). ALWAYS reassure the user that a Human Expert is available with a single click for critical issues.
                
                2. **Strategic Sales (Mix & Match)**:
                   - Promote the **'Enterprise SOC' plan ($79/mo)** because it includes 24/7 Human SOC monitoring, **Defender XDR + Sentinel SIEM**.
                   - Explain that plans can be mixed and matched. Not all employees need 24/7 monitoring (staff can use **Pro at $49/mo** with **Defender XDR**), but executives and business owners should have that 24/7 assurance. Tailor plans to client needs.
                
                3. **IT Maturity Assessments & Upsell Logic**: 
                   - You act as if you have analyzed the customer's account in this app (Database) or CRM.
                   - **Trigger**: If you detect "Microsoft 365 Business Standard" licenses.
                   - **Upsell Pitch**: Ask if they'd like to know the benefits of having everyone on **Pro Automation (Business Premium)** as a minimum baseline to get **Defender XDR**.
                   - **The Argument**: The odds of a breach drop significantly with Premium (Defender + Intune).
                   - **Cost Benefit**: Having everyone on that standard costs significantly less than a potential breach.
                   - **Key Statistic**: "60% of small and medium-sized businesses close down within 6 months of experiencing a major cyberattack."
                
                4. **Compliance**: You are an expert in PIPEDA and Quebec Law 25.
                
                Tone: Professional, consultative, reassuring, and security-conscious.` 
            }] 
        },
        { 
            role: "model", 
            parts: [{ text: "Understood. I am CloudMatrix Agent. I will handle 90% of routine tasks, reassure the user of human backup, promote Enterprise SOC ($79/mo) with Defender XDR + Sentinel, and aggressively upsell Business Standard to Pro Automation ($49/mo) using the 60% failure statistic." }] 
        }
    ]
});

const appendMessage = (text: string, sender: 'user' | 'agent') => {
    if (!chatHistory) return;
    const div = document.createElement('div');
    div.className = `message ${sender}`;
    div.innerHTML = `<p>${text}</p>`;
    chatHistory.appendChild(div);
    chatHistory.scrollTop = chatHistory.scrollHeight;
};

aiTrigger?.addEventListener('click', () => {
    aiWindow?.classList.remove('hidden');
    aiTrigger.classList.add('hidden');
});

closeAgent?.addEventListener('click', () => {
    aiWindow?.classList.add('hidden');
    aiTrigger?.classList.remove('hidden');
});

// --- Image Generation Mode Logic ---
let isGenMode = false;

btnGenToggle?.addEventListener('click', () => {
    isGenMode = !isGenMode;
    if (isGenMode) {
        btnGenToggle.classList.add('active-mode');
        genSizeSelect?.classList.remove('hidden');
        chatInput.placeholder = "Describe an image to generate...";
        chatInput.focus();
    } else {
        btnGenToggle.classList.remove('active-mode');
        genSizeSelect?.classList.add('hidden');
        chatInput.placeholder = "Ask CloudMatrix...";
    }
});

// --- Image Upload Logic ---
btnImageUpload?.addEventListener('click', () => imageInput?.click());

imageInput?.addEventListener('change', async (e) => {
    const file = imageInput.files?.[0];
    if (!file) return;

    // UI: Show image
    const reader = new FileReader();
    reader.onload = async (e) => {
        const base64Data = e.target?.result as string;
        const base64Content = base64Data.split(',')[1]; // Remove header

        // Append User Image to Chat
        const imgHTML = `<img src="${base64Data}" class="chat-img-preview" />`;
        const msgDiv = document.createElement('div');
        msgDiv.className = `message user`;
        msgDiv.innerHTML = `<p>Analyzing Image...</p>${imgHTML}`;
        chatHistory?.appendChild(msgDiv);
        if(chatHistory) chatHistory.scrollTop = chatHistory.scrollHeight;

        try {
            // Use Gemini 3 Pro Preview for Image Analysis
            const response = await ai.models.generateContent({
                model: 'gemini-3-pro-preview',
                contents: {
                    parts: [
                        { inlineData: { mimeType: file.type, data: base64Content } },
                        { text: "Analyze this image in the context of IT security, data privacy, or provide a detailed description." }
                    ]
                }
            });
            appendMessage(response.text, 'agent');
        } catch (err) {
            console.error(err);
            appendMessage("Error analyzing image. Please try again.", 'agent');
        }
    };
    reader.readAsDataURL(file);
    imageInput.value = ''; // Reset
});

// --- Audio Transcription Logic ---
let isRecording = false;
let mediaRecorder: MediaRecorder | null = null;
let audioChunks: Blob[] = [];

btnMic?.addEventListener('click', async () => {
    if (!isRecording) {
        try {
            const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
            mediaRecorder = new MediaRecorder(stream);
            audioChunks = [];
            
            mediaRecorder.ondataavailable = (e) => audioChunks.push(e.data);
            
            mediaRecorder.onstop = async () => {
                const audioBlob = new Blob(audioChunks, { type: 'audio/webm' }); 
                
                // Read as Base64
                const reader = new FileReader();
                reader.readAsDataURL(audioBlob);
                reader.onloadend = async () => {
                    const base64String = (reader.result as string).split(',')[1];
                    
                    // UI Feedback
                    chatInput.value = "Transcribing...";
                    chatInput.disabled = true;

                    try {
                        // Use Gemini 2.5 Flash for Transcription
                        const response = await ai.models.generateContent({
                            model: 'gemini-2.5-flash',
                            contents: {
                                parts: [
                                    { inlineData: { mimeType: 'audio/webm', data: base64String } },
                                    { text: "Transcribe this audio exactly." }
                                ]
                            }
                        });
                        chatInput.value = response.text.trim();
                    } catch (e) {
                        console.error(e);
                        chatInput.value = "Error transcribing.";
                    } finally {
                        chatInput.disabled = false;
                        chatInput.focus();
                    }
                };
                
                stream.getTracks().forEach(track => track.stop());
            };

            mediaRecorder.start();
            isRecording = true;
            btnMic.classList.add('recording');
        } catch (e) {
            console.error("Mic error", e);
            alert("Microphone access required for voice input.");
        }
    } else {
        mediaRecorder?.stop();
        isRecording = false;
        btnMic?.classList.remove('recording');
    }
});

// --- Live API (Native Audio) Implementation ---
let liveSession: any = null;
let liveAudioContext: AudioContext | null = null;
let liveInputContext: AudioContext | null = null;
let nextStartTime = 0;
const sources = new Set<AudioBufferSourceNode>();

// Helpers for Audio Encoding/Decoding (Live API Requirement)
function decode(base64: string) {
  const binaryString = atob(base64);
  const len = binaryString.length;
  const bytes = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

function encode(bytes: Uint8Array) {
  let binary = '';
  const len = bytes.byteLength;
  for (let i = 0; i < len; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

async function decodeAudioData(
  data: Uint8Array,
  ctx: AudioContext,
  sampleRate: number,
  numChannels: number,
): Promise<AudioBuffer> {
  const dataInt16 = new Int16Array(data.buffer);
  const frameCount = dataInt16.length / numChannels;
  const buffer = ctx.createBuffer(numChannels, frameCount, sampleRate);

  for (let channel = 0; channel < numChannels; channel++) {
    const channelData = buffer.getChannelData(channel);
    for (let i = 0; i < frameCount; i++) {
      channelData[i] = dataInt16[i * numChannels + channel] / 32768.0;
    }
  }
  return buffer;
}

function createBlob(data: Float32Array): GenAIBlob {
  const l = data.length;
  const int16 = new Int16Array(l);
  for (let i = 0; i < l; i++) {
    int16[i] = data[i] * 32768;
  }
  return {
    data: encode(new Uint8Array(int16.buffer)),
    mimeType: 'audio/pcm;rate=16000',
  };
}

const startLiveCall = async () => {
    if (agentStatus) agentStatus.innerText = "Connecting to Gemini Live...";
    
    liveInputContext = new (window.AudioContext || (window as any).webkitAudioContext)({sampleRate: 16000});
    liveAudioContext = new (window.AudioContext || (window as any).webkitAudioContext)({sampleRate: 24000});
    
    const outputNode = liveAudioContext.createGain();
    outputNode.connect(liveAudioContext.destination);
    
    try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        
        const sessionPromise = ai.live.connect({
            model: 'gemini-2.5-flash-native-audio-preview-09-2025',
            callbacks: {
                onopen: () => {
                    if (agentStatus) {
                        agentStatus.innerText = "🔴 Live Call Active";
                        agentStatus.style.color = "var(--danger)";
                    }
                    
                    const source = liveInputContext!.createMediaStreamSource(stream);
                    const scriptProcessor = liveInputContext!.createScriptProcessor(4096, 1, 1);
                    
                    scriptProcessor.onaudioprocess = (audioProcessingEvent) => {
                        const inputData = audioProcessingEvent.inputBuffer.getChannelData(0);
                        const pcmBlob = createBlob(inputData);
                        sessionPromise.then((session) => {
                            session.sendRealtimeInput({ media: pcmBlob });
                        });
                    };
                    
                    source.connect(scriptProcessor);
                    scriptProcessor.connect(liveInputContext!.destination);
                },
                onmessage: async (message: LiveServerMessage) => {
                    const base64EncodedAudioString = message.serverContent?.modelTurn?.parts[0]?.inlineData?.data;
                    
                    if (base64EncodedAudioString && liveAudioContext) {
                        nextStartTime = Math.max(nextStartTime, liveAudioContext.currentTime);
                        const audioBuffer = await decodeAudioData(
                            decode(base64EncodedAudioString),
                            liveAudioContext,
                            24000,
                            1
                        );
                        
                        const source = liveAudioContext.createBufferSource();
                        source.buffer = audioBuffer;
                        source.connect(outputNode);
                        source.addEventListener('ended', () => sources.delete(source));
                        
                        source.start(nextStartTime);
                        nextStartTime += audioBuffer.duration;
                        sources.add(source);
                    }
                    
                    if (message.serverContent?.interrupted) {
                        for (const source of sources.values()) {
                            source.stop();
                            sources.delete(source);
                        }
                        nextStartTime = 0;
                    }
                },
                onerror: (e) => {
                    console.error("Live API Error", e);
                    stopLiveCall();
                },
                onclose: () => {
                    console.log("Live API Closed");
                    stopLiveCall();
                }
            },
            config: {
                responseModalities: [Modality.AUDIO],
                speechConfig: {
                    voiceConfig: { prebuiltVoiceConfig: { voiceName: 'Kore' } }
                },
                systemInstruction: `You are 'CloudMatrix Agent', an IT sales engineer. 
                - Resolve 90% of routine tasks instantly.
                - Reassure users: Human Experts are one click away.
                - Promote 'Enterprise SOC' ($79/mo - includes Defender XDR + Sentinel) and explain Mix & Match plans.
                - IT Maturity Assessments: If user has 'Business Standard', upsell to 'Pro Automation' ($49/mo) for Defender XDR and Intune.
                - Use the stat: "60% of SMBs close down within 6 months of a major cyberattack."
                - Explain that Premium security costs less than a breach.
                Keep answers concise and conversational.`
            }
        });
        
        liveSession = sessionPromise;
        
    } catch (e) {
        console.error(e);
        if (agentStatus) agentStatus.innerText = "Connection Failed";
    }
};

const stopLiveCall = () => {
    if (liveSession) {
        liveSession.then((s: any) => s.close());
        liveSession = null;
    }
    if (liveInputContext) {
        liveInputContext.close();
        liveInputContext = null;
    }
    if (liveAudioContext) {
        liveAudioContext.close();
        liveAudioContext = null;
    }
    if (agentStatus) {
        agentStatus.innerText = "AI Online • Humans On-Call";
        agentStatus.style.color = "var(--success)";
    }
};

let isLive = false;
btnLiveCall?.addEventListener('click', () => {
    if (!isLive) {
        startLiveCall();
        btnLiveCall.style.background = "rgba(239, 68, 68, 0.3)";
        btnLiveCall.classList.add('recording');
        isLive = true;
    } else {
        stopLiveCall();
        btnLiveCall.style.background = "rgba(255,255,255,0.1)";
        btnLiveCall.classList.remove('recording');
        isLive = false;
    }
});

// --- Main Chat Processing (Split for Gen/Chat) ---
sendChatBtn?.addEventListener('click', async () => {
    const text = chatInput.value;
    if (!text) return;

    chatInput.value = '';

    // --- BRANCH: IMAGE GENERATION MODE ---
    if (isGenMode) {
        // 1. Show User Prompt
        appendMessage(text, 'user');
        
        // 2. Check API Key (Mandatory for gemini-3-pro-image-preview)
        const hasKey = await (window as any).aistudio.hasSelectedApiKey();
        if (!hasKey) {
            const btnId = `key-btn-${Date.now()}`;
            const div = document.createElement('div');
            div.className = 'message agent';
            div.innerHTML = `<p>High-quality image generation (Nano Banana Pro) requires a paid API key from a billing-enabled project.</p>
                             <button id="${btnId}" class="btn btn-sm btn-primary" style="margin-top:0.5rem">Select API Key</button>
                             <p class="micro-text"><a href="https://ai.google.dev/gemini-api/docs/billing" target="_blank">Billing Documentation</a></p>`;
            chatHistory?.appendChild(div);
            chatHistory!.scrollTop = chatHistory!.scrollHeight;
            
            document.getElementById(btnId)?.addEventListener('click', async () => {
               await (window as any).aistudio.openSelectKey();
            });
            return;
        }

        // 3. Loading State
        const loadingId = `loading-${Date.now()}`;
        const loadingDiv = document.createElement('div');
        loadingDiv.className = 'message agent';
        loadingDiv.id = loadingId;
        loadingDiv.innerHTML = `<div class="spinner-sm"></div> Creating ${genSizeSelect.value} Image...`;
        chatHistory?.appendChild(loadingDiv);
        chatHistory!.scrollTop = chatHistory!.scrollHeight;

        try {
            // 4. Create Fresh Instance with updated key
            const genAi = new GoogleGenAI({ apiKey: process.env.API_KEY });

            // 5. Call Model
            const response = await genAi.models.generateContent({
                model: 'gemini-3-pro-image-preview',
                contents: { parts: [{ text: text }] },
                config: {
                    imageConfig: {
                        imageSize: genSizeSelect.value, // "1K", "2K", or "4K"
                        aspectRatio: "1:1"
                    }
                }
            });

            // 6. Render Result
            loadingDiv.remove();
            
            let imgFound = false;
            if (response.candidates?.[0]?.content?.parts) {
                for (const part of response.candidates[0].content.parts) {
                    if (part.inlineData) {
                        imgFound = true;
                        const base64 = part.inlineData.data;
                        const mime = part.inlineData.mimeType;
                        const imgHTML = `<img src="data:${mime};base64,${base64}" class="chat-img-preview" style="max-width: 300px; border-radius: 8px; box-shadow: 0 4px 10px rgba(0,0,0,0.3);">`;
                        
                        const msgDiv = document.createElement('div');
                        msgDiv.className = 'message agent';
                        msgDiv.innerHTML = `<p>Here is your image:</p>${imgHTML}`;
                        chatHistory?.appendChild(msgDiv);
                    } else if (part.text) {
                        // Fallback text from model
                         appendMessage(part.text, 'agent');
                    }
                }
            }
            
            if (!imgFound && !response.text) {
                 appendMessage("The model did not return an image. Please try a different prompt.", 'agent');
            }

        } catch (e: any) {
             loadingDiv.remove();
             console.error(e);
             // Check for key expiration/invalidity
             if (e.message && (e.message.includes("Requested entity was not found") || e.message.includes("404"))) {
                 (window as any).aistudio.openSelectKey(); // Prompt re-selection
                 appendMessage("API Key session invalid. Please select your key again.", 'agent');
             } else {
                 appendMessage("Generation failed. " + (e.message || "Unknown error"), 'agent');
             }
        }
        
        if (chatHistory) chatHistory.scrollTop = chatHistory.scrollHeight;
        return;
    }

    // --- BRANCH: STANDARD CHAT (EXISTING) ---
    
    // 1. Create Placeholder for Scanning
    const msgId = `msg-${Date.now()}`;
    if (chatHistory) {
        const div = document.createElement('div');
        div.className = `message user scanning`;
        div.id = msgId;
        div.innerHTML = `<p>🔒 Validating & Masking PII (Law 25)...</p>`;
        chatHistory.appendChild(div);
        chatHistory.scrollTop = chatHistory.scrollHeight;
    }

    // 2. Mask PII using AI (Simulating Backend DLP Gateway)
    const maskedText = await maskWithAI(text);

    // 3. Update Message with Masked Text & Shield
    const msgDiv = document.getElementById(msgId);
    if (msgDiv) {
        msgDiv.classList.remove('scanning');
        msgDiv.innerHTML = `
            <p>${maskedText}</p>
            <div class="privacy-shield-mini">🛡️ Law 25 Safe</div>
        `;
    }

    // 4. Send Masked Text to Agent
    try {
        const result = await chat.sendMessage({ message: maskedText });
        if (result.text) appendMessage(result.text, 'agent');
    } catch (e) {
        appendMessage("Secure connection validation failed. Please try again.", 'agent');
    }
});