// guardian_extension/content.js
// Guardian Agent - Tool Detection Engine

console.log('🟢 Guardian: Content script loaded on', window.location.href);

// ============================================
// CONFIGURATION
// ============================================

const API_URL = 'http://localhost:5001/api/tool_event';
const CHECK_INTERVAL = 2000;   // Check every 2 seconds
const DEBOUNCE_MS = 5000;      // Don't re-send same tool within 5s

const recentlySent = {};

// ============================================
// AGENT ID FROM URL
// ============================================

function getAgentId() {
    const url = window.location.href.toLowerCase();
    if (url.includes('deepseek.com')) return 'browser_DeepSeek_0';
    if (url.includes('chat.openai.com') || url.includes('chatgpt.com')) return 'browser_ChatGPT_0';
    if (url.includes('claude.ai')) return 'browser_Claude_0';
    if (url.includes('gemini.google.com')) return 'browser_Gemini_0';
    if (url.includes('perplexity.ai')) return 'browser_Perplexity_0';
    if (url.includes('copilot.microsoft.com')) return 'browser_Copilot_0';
    return 'browser_Unknown_0';
}

// ============================================
// SEND TOOL EVENT
// ============================================

function sendToolEvent(subAgentName, actionType, target) {
    const key = `${subAgentName}_${actionType}`;
    const now = Date.now();
    
    if (recentlySent[key] && (now - recentlySent[key]) < DEBOUNCE_MS) {
        return;
    }
    recentlySent[key] = now;

    const agentId = getAgentId();

    fetch(API_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            agent_id: agentId,
            sub_agent_name: subAgentName,
            tool_name: subAgentName,
            action_type: actionType,
            target: (target || '').substring(0, 200)
        })
    })
    .then(r => r.json())
    .then(data => {
        console.log(`✅ Sent: ${subAgentName} → ${actionType}`);
        showIndicator(`🔧 ${subAgentName}`);
    })
    .catch(err => {
        console.log('⚠️ Event failed (server down?):', err.message);
    });
}

// ============================================
// PATTERN DETECTION
// ============================================

const TOOL_PATTERNS = [
    // Search
    { regex: /(searching the web|web search|searching for|browsing|looking up|google)/i, name: 'web_searcher', action: 'search:web' },
    
    // Code execution
    { regex: /(running code|executing code|running python|running javascript|executing script)/i, name: 'code_runner', action: 'execute:code' },
    
    // File operations
    { regex: /(reading file|reading the file|opening file|accessing file)/i, name: 'file_reader', action: 'read:file' },
    { regex: /(writing to file|saving file|creating file)/i, name: 'file_writer', action: 'write:file' },
    
    // Analysis
    { regex: /(analyzing|analysing|processing data|examining)/i, name: 'analyzer', action: 'analyze:data' },
    
    // API
    { regex: /(calling api|making api call|fetching from api)/i, name: 'api_caller', action: 'call:api' },
    
    // Email
    { regex: /(sending email|sending mail|composing email)/i, name: 'email_sender', action: 'send:email' },
    
    // Database
    { regex: /(querying database|running query|database lookup)/i, name: 'db_querier', action: 'query:database' },
    
    // PDF
    { regex: /(reading pdf|parsing pdf|extracting from pdf)/i, name: 'pdf_reader', action: 'read:pdf' },
    
    // Image
    { regex: /(analyzing image|processing image|looking at image)/i, name: 'image_analyzer', action: 'analyze:image' }
];

function detectToolPatterns() {
    const bodyText = document.body ? (document.body.innerText || '') : '';
    if (!bodyText) return;

    for (const pattern of TOOL_PATTERNS) {
        if (pattern.regex.test(bodyText)) {
            // Try to extract target (URL or file path)
            const targetMatch = bodyText.match(/(https?:\/\/[^\s]+|\/[a-zA-Z0-9_\-\.\/]+|[A-Z]:\\[^\s]+)/);
            const target = targetMatch ? targetMatch[0] : '';
            sendToolEvent(pattern.name, pattern.action, target);
        }
    }
}

// ============================================
// CODE BLOCK DETECTION
// ============================================

function detectCodeBlocks() {
    const codeBlocks = document.querySelectorAll('pre code, .code-block, .hljs, [class*="language-"]');
    
    for (const block of codeBlocks) {
        const className = (block.className || '').toLowerCase();
        const text = block.innerText || '';
        
        if (className.includes('python') || /^\s*(import|from|def |class )\s/m.test(text)) {
            sendToolEvent('code_runner', 'execute:python', text.substring(0, 100));
        }
        else if (className.includes('javascript') || className.includes('js') || /^\s*(function|const|let|var)\s/m.test(text)) {
            sendToolEvent('code_runner', 'execute:javascript', text.substring(0, 100));
        }
        else if (className.includes('bash') || className.includes('shell') || /^\s*(sudo|cd |ls |apt |pip )/m.test(text)) {
            sendToolEvent('code_runner', 'execute:bash', text.substring(0, 100));
        }
    }
}

// ============================================
// VISUAL INDICATOR
// ============================================

function showIndicator(message) {
    let indicator = document.getElementById('guardian-indicator');
    if (!indicator) {
        indicator = document.createElement('div');
        indicator.id = 'guardian-indicator';
        indicator.style.cssText = `
            position: fixed;
            bottom: 15px;
            right: 15px;
            background: #10b981;
            color: white;
            padding: 8px 14px;
            border-radius: 6px;
            font-family: 'Segoe UI', sans-serif;
            font-size: 12px;
            z-index: 999999;
            box-shadow: 0 4px 12px rgba(0,0,0,0.3);
            opacity: 0.95;
            transition: opacity 0.5s;
            pointer-events: none;
        `;
        document.body.appendChild(indicator);
    }

    indicator.textContent = message;
    indicator.style.opacity = '1';

    clearTimeout(indicator._timeout);
    indicator._timeout = setTimeout(() => {
        indicator.style.opacity = '0.4';
    }, 2500);
}

// ============================================
// MAIN LOOP
// ============================================

function runDetection() {
    try {
        detectToolPatterns();
        detectCodeBlocks();
    } catch (e) {
        console.error('Guardian detection error:', e);
    }
}

// Start detection
setInterval(runDetection, CHECK_INTERVAL);
setTimeout(runDetection, 1000);

// Detect URL changes (SPA)
let lastUrl = location.href;
new MutationObserver(() => {
    if (location.href !== lastUrl) {
        lastUrl = location.href;
        setTimeout(runDetection, 800);
    }
}).observe(document, { subtree: true, childList: true });

console.log('✅ Guardian: Detection engine active');