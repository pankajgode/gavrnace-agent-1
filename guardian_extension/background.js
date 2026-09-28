// guardian_extension/background.js
// Guardian Agent - Clean Detection (No Spam)

console.log('🔵 Guardian: Background script loaded');

const AI_URLS = [
    'chat.deepseek.com',
    'www.deepseek.com',
    'chat.openai.com',
    'chatgpt.com',
    'claude.ai',
    'gemini.google.com',
    'perplexity.ai',
    'copilot.microsoft.com'
];

// ============================================
// DETECT AI AGENTS (DEDUPLICATED)
// ============================================

async function detectAIAgents() {
    try {
        const tabs = await chrome.tabs.query({});
        const detectedAgents = [];
        const seenNames = new Set(); // Prevent duplicates

        for (const tab of tabs) {
            if (!tab.url) continue;

            const agent = getAgentFromUrl(tab.url);
            if (agent && !seenNames.has(agent)) {
                seenNames.add(agent);
                detectedAgents.push({
                    model_name: agent,
                    url: tab.url,
                    pid: 0,
                    title: tab.title || ''
                });

                // Inject content script
                try {
                    await chrome.scripting.executeScript({
                        target: { tabId: tab.id },
                        files: ['content.js']
                    });
                } catch (e) {
                    // Already injected - ignore
                }
            }
        }

        // Send each unique agent to server
        for (const agent of detectedAgents) {
            try {
                await fetch('http://localhost:5001/api/detect', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(agent)
                });
            } catch (e) {
                // Server not running - ignore
            }
        }

        if (detectedAgents.length > 0) {
            console.log(`🔄 Detected ${detectedAgents.length} unique AI agents`);
        }

    } catch (e) {
        console.error('Detection error:', e);
    }
}

// ============================================
// URL → AGENT NAME MAPPING
// ============================================

function getAgentFromUrl(url) {
    const lower = url.toLowerCase();
    if (lower.includes('deepseek.com')) return 'DeepSeek';
    if (lower.includes('chat.openai.com') || lower.includes('chatgpt.com')) return 'ChatGPT';
    if (lower.includes('claude.ai')) return 'Claude';
    if (lower.includes('gemini.google.com')) return 'Gemini';
    if (lower.includes('perplexity.ai')) return 'Perplexity';
    if (lower.includes('copilot.microsoft.com')) return 'Copilot';
    return null;
}

// ============================================
// TRIGGERS
// ============================================

// Run on startup
detectAIAgents();

// Run every 15 seconds
setInterval(detectAIAgents, 15000);

// Run when a tab finishes loading
chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
    if (changeInfo.status === 'complete' && tab.url) {
        setTimeout(detectAIAgents, 1000);
    }
});

// Run when a new tab is created
chrome.tabs.onCreated.addListener(() => {
    setTimeout(detectAIAgents, 2000);
});

// Run when a tab is closed
chrome.tabs.onRemoved.addListener(() => {
    setTimeout(detectAIAgents, 1000);
});

console.log('✅ Guardian: Background script ready');