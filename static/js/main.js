let attackChart = null;

async function fetchAlerts() {
    try {
        const response = await fetch('/api/alerts');
        const data = await response.json();
        
        updateMetrics(data.stats);
        renderTable(data.alerts);
        updateChart(data.alerts);
        updateChainStatus(data.tamper_alert, data.chain_stats);
        
    } catch (error) {
        console.error('Error fetching alerts:', error);
    }
}

// ── Tamper-Evident Chain Status ──────────────────────────────────────────────
function updateChainStatus(tamperAlert, chainStats) {
    const banner = document.getElementById('tamper-alert-banner');
    const statusText = document.getElementById('chain-status-text');
    const statusCard = document.getElementById('chain-status-card');

    if (tamperAlert) {
        // Show red critical banner
        if (banner) {
            banner.style.display = 'flex';
            // Override the "display:none" inline style to show it
            banner.removeAttribute('style');
            banner.style.cssText = 'display:flex; align-items:center; gap:16px; background: linear-gradient(135deg, rgba(239,68,68,0.18) 0%, rgba(239,68,68,0.04) 100%); border: 1px solid #ef4444; border-radius: 12px; padding: 16px 22px; margin-bottom: 28px;';
        }
        if (statusCard) {
            statusCard.style.background  = 'rgba(239,68,68,0.08)';
            statusCard.style.borderColor = 'rgba(239,68,68,0.35)';
        }
        if (statusText) {
            statusText.style.color = '#ef4444';
            statusText.textContent = '🚨 INTEGRITY VIOLATION — Chain tampered!';
        }
    } else {
        if (banner) banner.style.display = 'none';
        if (statusCard) {
            statusCard.style.background  = 'rgba(16,185,129,0.08)';
            statusCard.style.borderColor = 'rgba(16,185,129,0.25)';
        }
        if (statusText && chainStats) {
            statusText.style.color = '#10b981';
            statusText.textContent = `✅ Integrity OK — ${chainStats.total_blocks} blocks sealed`;
        } else if (statusText) {
            statusText.style.color = '#10b981';
            statusText.textContent = '✅ Chain Integrity: Valid';
        }
    }
}

function updateMetrics(stats) {
    const valTotal = document.getElementById('val-total-logs');
    if (valTotal) valTotal.innerText = stats.total_logs_processed.toLocaleString();
    const valCrit = document.getElementById('val-critical');
    if (valCrit) valCrit.innerText = stats.critical.toLocaleString();
    const valHigh = document.getElementById('val-high');
    if (valHigh) valHigh.innerText = stats.high.toLocaleString();
    const valMedLow = document.getElementById('val-med-low');
    if (valMedLow) valMedLow.innerText = (stats.medium + stats.low).toLocaleString();
}

function renderTable(alerts) {
    const tbody = document.getElementById('alerts-tbody');
    if (!tbody) return;
    tbody.innerHTML = '';
    
    // Take the top 50 most recent alerts for performance
    const recentAlerts = alerts.slice(0, 50);
    
    recentAlerts.forEach((alert, index) => {
        const tr = document.createElement('tr');
        // Add animation class for the newest alerts
        if (index < 2) tr.classList.add('new-alert');
        
        tr.innerHTML = `
            <td style="white-space: nowrap;">${alert.timestamp.split('.')[0]}</td>
            <td style="font-family: monospace;">${alert.ip_address}</td>
            <td style="font-weight: bold; color: var(--accent);">#${alert.id || 'N/A'}</td>
            <td><strong>${alert.attack_type}</strong></td>
            <td><span class="tag tag-${alert.severity}">${alert.severity}</span></td>
            <td><span class="action-text">${alert.suggested_action}</span></td>
        `;
        tbody.appendChild(tr);
    });
}

function updateChart(alerts) {
    const canvas = document.getElementById('attackTypeChart');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    
    // Count occurrences
    const counts = {};
    alerts.forEach(a => {
        counts[a.attack_type] = (counts[a.attack_type] || 0) + 1;
    });
    
    let labels, dataArr, bgColors;
    
    if (Object.keys(counts).length === 0) {
        labels = ['No Threats Detected'];
        dataArr = [1];
        bgColors = ['#1e293b']; // muted grey for empty state
    } else {
        labels = Object.keys(counts);
        dataArr = Object.values(counts);
        bgColors = ['#ef4444', '#f97316', '#eab308', '#3b82f6', '#a855f7', '#14b8a6', '#f43f5e'];
    }
    
    const config = {
        type: 'doughnut',
        data: {
            labels: labels,
            datasets: [{
                data: dataArr,
                backgroundColor: bgColors,
                borderWidth: 0,
                hoverOffset: Object.keys(counts).length === 0 ? 0 : 10
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            cutout: '75%',
            plugins: {
                legend: {
                    position: 'right',
                    labels: { color: '#f8fafc', font: { family: 'Inter', size: 12 }, padding: 20 }
                },
                tooltip: {
                    enabled: Object.keys(counts).length > 0 // disable tooltips for empty state
                }
            }
        }
    };
    
    if (attackChart) {
        attackChart.destroy(); // Destroy and recreate to ensure clean data binding
    }
    attackChart = new Chart(ctx, config);
}

// Initial fetch
fetchAlerts();

// Refresh every 10 seconds to simulate a live updating dashboard
setInterval(fetchAlerts, 10000);

// File Upload Handler
const uploadBtn = document.getElementById('uploadBtn');
if (uploadBtn) {
    uploadBtn.addEventListener('click', async () => {
        const fileInput = document.getElementById('logFileUpload');
        const statusText = document.getElementById('uploadStatus');
        
        if (!fileInput.files.length) {
            statusText.innerText = "Please select a file first.";
            statusText.style.color = "var(--critical)";
            return;
        }
        
        const file = fileInput.files[0];
        const formData = new FormData();
        formData.append('file', file);
        
        statusText.innerText = "Analyzing file via Rule Pipeline...";
        statusText.style.color = "var(--text-main)";
        uploadBtn.disabled = true;
        
        try {
            const response = await fetch('/api/upload', {
                method: 'POST',
                body: formData
            });

            // Not authenticated → redirect to login
            if (response.status === 401) {
                statusText.innerText = 'Authentication required. Redirecting to login...';
                statusText.style.color = 'var(--critical)';
                setTimeout(() => { window.location.href = '/login?next=/'; }, 1000);
                return;
            }

            const result = await response.json();

            if (response.ok) {
                let msg = `Success: ${result.message}`;
                if (result.auto_blocked_ips && result.auto_blocked_ips.length > 0) {
                    msg += ` 🚫 ${result.auto_blocked_ips.length} IP(s) auto-blocked → Threat Intel.`;
                    statusText.style.color = 'var(--critical)';
                } else {
                    statusText.style.color = 'var(--low)';
                }
                statusText.innerText = msg;
                fetchAlerts(); // Immediately refresh dashboard
            } else {
                statusText.innerText = `Error: ${result.error}`;
                statusText.style.color = "var(--critical)";
            }
        } catch (error) {
            statusText.innerText = "Failed to communicate with server.";
            statusText.style.color = "var(--critical)";
        } finally {
            uploadBtn.disabled = false;
        }
    });
}

// Clear Logs Handler
const clearBtn = document.getElementById('clearBtn');
if (clearBtn) {
    clearBtn.addEventListener('click', async () => {
        if (!confirm("Are you sure you want to clear all logs from the dashboard?")) return;
        try {
            const response = await fetch('/api/clear', { method: 'POST' });
            if (response.ok) {
                const uploadStatus = document.getElementById('uploadStatus');
                if (uploadStatus) {
                    uploadStatus.innerText = "Logs cleared successfully.";
                    uploadStatus.style.color = "var(--medium)";
                }
                if (typeof fetchAlerts === 'function') {
                    fetchAlerts(); // clear UI immediately
                }
                const path = window.location.pathname;
                if (path === '/logs' || path === '/chain' || path === '/threat-intel' || path === '/search') {
                    setTimeout(() => window.location.reload(), 300);
                }
            }
        } catch (e) {
            console.error("Failed to clear logs");
        }
    });
}

// ── AI Assistant Handler ───────────────────────────────────────────────────────
const aiAskBtn = document.getElementById('aiAskBtn');
const aiQueryInput = document.getElementById('aiQueryInput');
const chatBox = document.getElementById('chatBox');
const aiClearBtn = document.getElementById('aiClearBtn');

const welcomeMessage = `Hello! I'm your AI SOC Analyst. I have access to all your ingested logs, threat intel, and alerts.<br><br>What would you like to know?`;

function formatAnswer(text) {
    return text
        .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
        .replace(/```([\s\S]*?)```/g, '<pre style="background: rgba(0,0,0,0.3); padding: 8px; border-radius: 4px; overflow-x: auto;"><code>$1</code></pre>')
        .replace(/`(.*?)`/g, '<code style="background: rgba(0,0,0,0.3); padding: 2px 4px; border-radius: 4px;">$1</code>')
        .replace(/\n/g, '<br>');
}

async function loadChatHistory() {
    if (!chatBox) return; // Only run on RAG page
    try {
        const response = await fetch('/api/chat_history');
        const data = await response.json();
        chatBox.innerHTML = '';
        
        if (data.history && data.history.length > 0) {
            data.history.forEach(msg => {
                if (msg.role === 'user') {
                    appendMessage(msg.content, 'user-msg', 'align-self: flex-end; background: rgba(255,255,255,0.1); border: 1px solid rgba(255,255,255,0.2); padding: 10px 14px; border-radius: 8px; max-width: 80%;');
                } else {
                    appendMessage(formatAnswer(msg.content), 'ai-msg', 'align-self: flex-start; background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.2); padding: 14px 18px; border-radius: 8px; max-width: 80%; line-height: 1.5;');
                }
            });
        } else {
            // Show welcome message if no history
            appendMessage(welcomeMessage, 'ai-msg', 'align-self: flex-start; background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.2); padding: 14px 18px; border-radius: 8px; max-width: 80%; line-height: 1.5;');
        }
    } catch (e) {
        console.error("Failed to load chat history");
    }
}

async function clearChat() {
    try {
        const response = await fetch('/api/clear_chat', { method: 'POST' });
        if (response.ok) {
            chatBox.innerHTML = '';
            appendMessage(welcomeMessage, 'ai-msg', 'align-self: flex-start; background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.2); padding: 14px 18px; border-radius: 8px; max-width: 80%; line-height: 1.5;');
        }
    } catch (e) {
        console.error("Failed to clear chat");
    }
}

async function askAI() {
    const question = aiQueryInput.value.trim();
    if (!question) return;
    
    // Add User message
    appendMessage(question, 'user-msg', 'align-self: flex-end; background: rgba(255,255,255,0.1); border: 1px solid rgba(255,255,255,0.2); padding: 10px 14px; border-radius: 8px; max-width: 80%;');
    aiQueryInput.value = '';
    
    // Disable input while fetching
    aiAskBtn.disabled = true;
    aiQueryInput.disabled = true;
    
    // Add loading indicator
    const loadingId = 'loading-' + Date.now();
    appendMessage('Thinking...', 'ai-msg', 'align-self: flex-start; background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.2); padding: 10px 14px; border-radius: 8px; max-width: 80%; opacity: 0.7;', loadingId);
    
    try {
        const response = await fetch('/api/ask_ai', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ question: question })
        });
        
        // Remove loading
        document.getElementById(loadingId)?.remove();
        
        if (response.status === 401) {
            appendMessage('Authentication required. Please login.', 'ai-msg error', 'align-self: flex-start; background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.2); padding: 10px 14px; border-radius: 8px; max-width: 80%; color: #ef4444;');
            return;
        }
        
        const data = await response.json();
        if (response.ok) {
            appendMessage(formatAnswer(data.answer), 'ai-msg', 'align-self: flex-start; background: rgba(99, 102, 241, 0.1); border: 1px solid rgba(99, 102, 241, 0.2); padding: 14px 18px; border-radius: 8px; max-width: 80%; line-height: 1.5;');
        } else {
            appendMessage(`Error: ${data.error}`, 'ai-msg error', 'align-self: flex-start; background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.2); padding: 10px 14px; border-radius: 8px; max-width: 80%; color: #ef4444;');
        }
    } catch (e) {
        document.getElementById(loadingId)?.remove();
        appendMessage('Network error. Failed to reach AI.', 'ai-msg error', 'align-self: flex-start; background: rgba(239, 68, 68, 0.1); border: 1px solid rgba(239, 68, 68, 0.2); padding: 10px 14px; border-radius: 8px; max-width: 80%; color: #ef4444;');
    } finally {
        aiAskBtn.disabled = false;
        aiQueryInput.disabled = false;
        aiQueryInput.focus();
    }
}

function appendMessage(text, className, style, id = null) {
    const msgDiv = document.createElement('div');
    msgDiv.className = `chat-msg ${className}`;
    msgDiv.style.cssText = style;
    msgDiv.innerHTML = text; // use innerHTML because of formatting
    if (id) msgDiv.id = id;
    
    chatBox.appendChild(msgDiv);
    chatBox.scrollTop = chatBox.scrollHeight;
}

if (aiAskBtn) {
    aiAskBtn.addEventListener('click', askAI);
    loadChatHistory();
}
if (aiQueryInput) {
    aiQueryInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') askAI();
    });
}
if (aiClearBtn) {
    aiClearBtn.addEventListener('click', clearChat);
}

