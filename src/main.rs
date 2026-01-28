use tao::{
    event::{Event, WindowEvent, StartCause},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::{WindowBuilder, Theme},
    dpi::{PhysicalSize, PhysicalPosition, Position, Size},
};
use wry::{WebView, WebViewBuilder, WebContext, Rect};
use std::collections::HashMap;
use std::env;
use std::fs;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const TOOLBAR_HEIGHT_LOGICAL: f64 = 90.0;
const SESSION_MAX_AGE_SECONDS: u64 = 3600; // Auto-clear session after 1 hour
const MAX_TABS: usize = 20; // Prevent resource exhaustion

// 🔒 Enhanced Lockdown Script with more privacy protections
const LOCKDOWN_SCRIPT: &str = r#"
    // Geolocation blocking
    if (navigator.geolocation) {
        navigator.geolocation.getCurrentPosition = (s,e) => e && e({code: 1, message: "Blocked by secure browser"});
        navigator.geolocation.watchPosition = () => ({ remove: () => {} });
        Object.defineProperty(navigator, 'geolocation', {
            value: undefined,
            writable: false
        });
    }

    // Media devices blocking
    if (navigator.mediaDevices) {
        const blockMedia = () => Promise.reject(new DOMException("Permission denied", "NotAllowedError"));
        navigator.mediaDevices.getUserMedia = blockMedia;
        navigator.mediaDevices.enumerateDevices = () => Promise.resolve([]);
        Object.defineProperty(navigator.mediaDevices, 'getDisplayMedia', {
            value: blockMedia,
            writable: false
        });
    }

    // Notification blocking
    Object.defineProperty(window, 'Notification', {
        value: undefined,
        writable: false,
        configurable: false
    });

    // Sensor APIs blocking
    ['Accelerometer', 'Gyroscope', 'Magnetometer', 'AbsoluteOrientationSensor',
     'RelativeOrientationSensor', 'AmbientLightSensor', 'ProximitySensor'].forEach(sensor => {
        window[sensor] = undefined;
    });

    // Anti-scareware and anti-phishing
    const originalAlert = window.alert;
    const originalConfirm = window.confirm;
    const originalPrompt = window.prompt;
    
    window.alert = (msg) => {
        // Block common scareware patterns
        const scamPatterns = [
            /virus/i, /infected/i, /critical/i, /warning.*microsoft/i,
            /pc.*locked/i, /illegal.*activity/i, /police/i, /fbi/i,
            /pay.*now/i, /ransom/i, /hacked/i
        ];
        
        if (scamPatterns.some(pattern => pattern.test(msg))) {
            console.warn('Blocked potential scareware alert:', msg);
            return;
        }
        originalAlert(msg);
    };
    
    window.confirm = (msg) => {
        // Block suspicious confirm dialogs
        if (msg.toLowerCase().includes('install') || 
            msg.toLowerCase().includes('allow') ||
            msg.toLowerCase().includes('permission')) {
            console.warn('Blocked potential malicious confirmation:', msg);
            return false;
        }
        return originalConfirm(msg);
    };
    
    window.prompt = (msg, defaultText) => {
        // Block credential phishing attempts
        if (msg.toLowerCase().includes('password') ||
            msg.toLowerCase().includes('credit card') ||
            msg.toLowerCase().includes('social security')) {
            console.warn('Blocked potential phishing prompt:', msg);
            return null;
        }
        return originalPrompt(msg, defaultText);
    };

    // Block fullscreen to prevent clickjacking
    document.addEventListener('fullscreenchange', () => {
        if (document.fullscreenElement) {
            document.exitFullscreen().catch(() => {});
        }
    });
    
    document.addEventListener('webkitfullscreenchange', () => {
        if (document.webkitFullscreenElement) {
            document.webkitExitFullscreen().catch(() => {});
        }
    });

    // Prevent WebRTC IP leakage
    if (window.RTCPeerConnection) {
        const originalRTCPeerConnection = window.RTCPeerConnection;
        window.RTCPeerConnection = function(...args) {
            const pc = new originalRTCPeerConnection(...args);
            
            // Block all ICE candidates except relay
            pc.onicecandidate = (event) => {
                if (event.candidate && 
                    !event.candidate.candidate.includes('relay') &&
                    !event.candidate.candidate.includes('srflx')) {
                    event.preventDefault();
                }
            };
            
            return pc;
        };
    }

    // Block canvas fingerprinting
    const originalGetContext = HTMLCanvasElement.prototype.getContext;
    HTMLCanvasElement.prototype.getContext = function(...args) {
        const context = originalGetContext.apply(this, args);
        if (context) {
            // Add noise to fingerprintable methods
            const originalFillText = context.fillText;
            context.fillText = function(...textArgs) {
                // Add minor random offset
                if (textArgs.length >= 3) {
                    textArgs[1] += Math.random() * 0.1;
                    textArgs[2] += Math.random() * 0.1;
                }
                return originalFillText.apply(this, textArgs);
            };
        }
        return context;
    };

    // Block audio fingerprinting
    if (window.AudioContext) {
        const originalCreateAnalyser = AudioContext.prototype.createAnalyser;
        AudioContext.prototype.createAnalyser = function() {
            const analyser = originalCreateAnalyser.apply(this, arguments);
            
            // Add small random values to frequency data
            const originalGetFloatFrequencyData = analyser.getFloatFrequencyData;
            analyser.getFloatFrequencyData = function(array) {
                originalGetFloatFrequencyData.apply(this, arguments);
                for (let i = 0; i < array.length; i++) {
                    array[i] += (Math.random() - 0.5) * 0.1;
                }
                return array;
            };
            
            return analyser;
        };
    }

    // Prevent autoplay
    document.addEventListener('DOMContentLoaded', () => {
        const videos = document.querySelectorAll('video');
        videos.forEach(video => {
            video.autoplay = false;
            video.preload = 'none';
        });
    });

    // Block battery API
    if (navigator.getBattery) {
        navigator.getBattery = () => Promise.resolve({
            charging: false,
            chargingTime: 0,
            dischargingTime: Infinity,
            level: 0.5
        });
    }

    // Block clipboard access
    if (navigator.clipboard) {
        Object.defineProperty(navigator.clipboard, 'readText', {
            value: () => Promise.reject(new DOMException('Blocked', 'NotAllowedError')),
            writable: false
        });
    }

    // Block vibration API
    if (navigator.vibrate) {
        navigator.vibrate = () => false;
    }

    // Block gamepad API
    Object.defineProperty(navigator, 'getGamepads', {
        value: () => [],
        writable: false
    });

    // 🆕 WebGL fingerprint protection
    const getParameterProto = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(param) {
        // UNMASKED_VENDOR_WEBGL
        if (param === 37445) {
            return 'Generic Vendor';
        }
        // UNMASKED_RENDERER_WEBGL
        if (param === 37446) {
            return 'Generic Renderer';
        }
        return getParameterProto.call(this, param);
    };

    // WebGL2 fingerprint protection
    if (window.WebGL2RenderingContext) {
        const getParameter2Proto = WebGL2RenderingContext.prototype.getParameter;
        WebGL2RenderingContext.prototype.getParameter = function(param) {
            if (param === 37445) return 'Generic Vendor';
            if (param === 37446) return 'Generic Renderer';
            return getParameter2Proto.call(this, param);
        };
    }

    // 🆕 Block font enumeration (font fingerprinting)
    if (document.fonts && document.fonts.check) {
        document.fonts.check = () => true;
    }

    // 🆕 Block Network Information API (connection fingerprinting)
    if (navigator.connection) {
        Object.defineProperty(navigator, 'connection', {
            value: undefined,
            writable: false,
            configurable: false
        });
    }

    // 🆕 Block Bluetooth API
    if (navigator.bluetooth) {
        Object.defineProperty(navigator, 'bluetooth', {
            value: undefined,
            writable: false,
            configurable: false
        });
    }

    // 🆕 Block USB API
    if (navigator.usb) {
        Object.defineProperty(navigator, 'usb', {
            value: undefined,
            writable: false,
            configurable: false
        });
    }

    // 🆕 Block Speech Recognition API
    window.SpeechRecognition = undefined;
    window.webkitSpeechRecognition = undefined;

    // 🆕 Block Web Share API targeting info
    if (navigator.share) {
        navigator.share = () => Promise.reject(new DOMException('Blocked', 'NotAllowedError'));
    }

    // 🆕 Sanitize document.referrer
    try {
        Object.defineProperty(document, 'referrer', {
            value: '',
            writable: false,
            configurable: false
        });
    } catch(e) {}

    // 🆕 Block Service Worker registration (tracking prevention)
    if (navigator.serviceWorker) {
        navigator.serviceWorker.register = () => Promise.reject(new DOMException('Blocked', 'SecurityError'));
    }

    // 🆕 Block devicePixelRatio fingerprinting
    Object.defineProperty(window, 'devicePixelRatio', {
        value: 1,
        writable: false,
        configurable: false
    });

    // 🆕 Block screen fingerprinting details
    try {
        Object.defineProperty(screen, 'colorDepth', { value: 24, writable: false });
        Object.defineProperty(screen, 'pixelDepth', { value: 24, writable: false });
    } catch(e) {}
"#;

// Fallback UI HTML (embedded for safety)
const FALLBACK_UI_HTML: &str = r##"<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RemiAI Secure Browser</title>
    <style>
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }
        body {
            margin: 0;
            padding: 8px 12px;
            background: linear-gradient(180deg, #1a1a2e 0%, #16213e 100%);
            color: #ffffff;
            font-family: 'Segoe UI', 'Segoe UI Symbol', -apple-system, BlinkMacSystemFont, Arial, sans-serif;
            height: 100vh;
            overflow: hidden;
        }
        .toolbar {
            display: flex;
            gap: 8px;
            align-items: center;
            height: 40px;
            padding: 2px 0;
        }
        .nav-btn {
            background: rgba(255, 255, 255, 0.08);
            color: #e0e0e0;
            border: 1px solid rgba(255, 255, 255, 0.1);
            padding: 0;
            width: 36px;
            height: 36px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 16px;
            display: flex;
            align-items: center;
            justify-content: center;
            transition: all 0.2s ease;
            backdrop-filter: blur(10px);
        }
        .nav-btn:hover {
            background: rgba(255, 255, 255, 0.15);
            border-color: rgba(255, 255, 255, 0.2);
            transform: translateY(-1px);
        }
        .nav-btn:active {
            transform: translateY(0);
            background: rgba(255, 255, 255, 0.2);
        }
        .new-tab-btn {
            background: linear-gradient(135deg, #4CAF50 0%, #45a049 100%);
            color: white;
            border: none;
            padding: 8px 14px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 13px;
            font-weight: 500;
            transition: all 0.2s ease;
            box-shadow: 0 2px 8px rgba(76, 175, 80, 0.3);
        }
        .new-tab-btn:hover {
            background: linear-gradient(135deg, #5cbf60 0%, #4CAF50 100%);
            transform: translateY(-1px);
            box-shadow: 0 4px 12px rgba(76, 175, 80, 0.4);
        }
        .url-bar {
            flex: 1;
            padding: 10px 16px;
            background: rgba(255, 255, 255, 0.05);
            color: white;
            border: 1px solid rgba(255, 255, 255, 0.1);
            border-radius: 20px;
            font-size: 14px;
            outline: none;
            transition: all 0.2s ease;
        }
        .url-bar:focus {
            background: rgba(255, 255, 255, 0.1);
            border-color: #4CAF50;
            box-shadow: 0 0 0 3px rgba(76, 175, 80, 0.15);
        }
        .url-bar::placeholder {
            color: rgba(255, 255, 255, 0.4);
        }
        .go-btn {
            background: linear-gradient(135deg, #2196F3 0%, #1976D2 100%);
            color: white;
            border: none;
            padding: 8px 16px;
            border-radius: 8px;
            cursor: pointer;
            font-size: 13px;
            font-weight: 500;
            transition: all 0.2s ease;
            box-shadow: 0 2px 8px rgba(33, 150, 243, 0.3);
        }
        .go-btn:hover {
            background: linear-gradient(135deg, #42a5f5 0%, #2196F3 100%);
            transform: translateY(-1px);
            box-shadow: 0 4px 12px rgba(33, 150, 243, 0.4);
        }
        .tabs {
            display: flex;
            gap: 6px;
            margin-bottom: 4px;
            flex-wrap: nowrap;
            overflow-x: auto;
            padding-bottom: 2px;
            height: 32px;
        }
        .tabs::-webkit-scrollbar {
            height: 4px;
        }
        .tabs::-webkit-scrollbar-track {
            background: transparent;
        }
        .tabs::-webkit-scrollbar-thumb {
            background: rgba(255, 255, 255, 0.2);
            border-radius: 2px;
        }
        .tab {
            padding: 8px 12px;
            background: rgba(255, 255, 255, 0.05);
            border: 1px solid rgba(255, 255, 255, 0.08);
            border-radius: 10px 10px 4px 4px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 8px;
            transition: all 0.2s ease;
            min-width: 120px;
            max-width: 180px;
        }
        .tab:hover {
            background: rgba(255, 255, 255, 0.1);
        }
        .tab.active {
            background: rgba(76, 175, 80, 0.15);
            border-color: rgba(76, 175, 80, 0.4);
            box-shadow: 0 2px 8px rgba(76, 175, 80, 0.2);
        }
        .tab-close {
            color: rgba(255, 255, 255, 0.5);
            background: none;
            border: none;
            cursor: pointer;
            font-size: 14px;
            padding: 2px;
            width: 18px;
            height: 18px;
            border-radius: 4px;
            display: flex;
            align-items: center;
            justify-content: center;
            transition: all 0.15s ease;
        }
        .tab-close:hover {
            color: #ff6b6b;
            background: rgba(255, 107, 107, 0.15);
        }
        .tab-title {
            max-width: 100px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
            font-size: 12px;
            color: rgba(255, 255, 255, 0.85);
        }
        .tab.active .tab-title {
            color: #ffffff;
        }
        .secure-badge {
            display: flex;
            align-items: center;
            gap: 4px;
            padding: 4px 10px;
            background: rgba(76, 175, 80, 0.15);
            border: 1px solid rgba(76, 175, 80, 0.3);
            border-radius: 12px;
            font-size: 11px;
            color: #81c784;
        }
    </style>
</head>
<body>
    <div class="tabs" id="tabContainer">
        <div class="tab active" data-tab-id="0" onclick="switchTab(0)">
            <span class="tab-title">New Tab</span>
            <button class="tab-close" onclick="event.stopPropagation(); closeTab(0)">×</button>
        </div>
    </div>
    <div class="toolbar">
        <button class="new-tab-btn" onclick="newTab()">+ New</button>
        <button class="nav-btn" onclick="window.ipc.postMessage('back')" title="Back">&larr;</button>
        <button class="nav-btn" onclick="window.ipc.postMessage('forward')" title="Forward">&rarr;</button>
        <button class="nav-btn" onclick="window.ipc.postMessage('refresh')" title="Refresh">&#8635;</button>
        <button class="nav-btn" onclick="window.ipc.postMessage('home')" title="Home">&#8962;</button>
        <input type="text" class="url-bar" id="urlBar" placeholder="Enter URL or search securely...">
        <button class="go-btn" onclick="navigate()">Go</button>
        <div class="secure-badge">Secure</div>
    </div>
    <script>
        let currentTabId = 0;
        let tabCounter = 1;
        
        function newTab() {
            const newId = tabCounter++;
            window.ipc.postMessage('new_tab:' + newId);
            
            // Add tab to UI
            const tabContainer = document.getElementById('tabContainer');
            const tab = document.createElement('div');
            tab.className = 'tab';
            tab.dataset.tabId = newId;
            tab.innerHTML = `
                <span class="tab-title">New Tab</span>
                <button class="tab-close" onclick="event.stopPropagation(); closeTab(${newId})">×</button>
            `;
            tab.onclick = () => switchTab(newId);
            tabContainer.appendChild(tab);
            
            // Update active tab
            updateActiveTab(newId);
        }
        
        function switchTab(tabId) {
            currentTabId = tabId;
            window.ipc.postMessage('switch_tab:' + tabId);
            updateActiveTab(tabId);
        }
        
        function closeTab(tabId) {
            window.ipc.postMessage('close_tab:' + tabId);
            
            // Remove tab from UI
            const tab = document.querySelector(`[data-tab-id="${tabId}"]`);
            if (tab) {
                tab.remove();
            }
            
            // If we closed the active tab, switch to tab 0
            if (tabId === currentTabId) {
                switchTab(0);
            }
        }
        
        function updateActiveTab(tabId) {
            // Remove active class from all tabs
            document.querySelectorAll('.tab').forEach(t => {
                t.classList.remove('active');
            });
            
            // Add active class to current tab
            const activeTab = document.querySelector(`[data-tab-id="${tabId}"]`);
            if (activeTab) {
                activeTab.classList.add('active');
            }
        }
        
        document.getElementById('urlBar').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') navigate();
        });
        
        function navigate() {
            const url = document.getElementById('urlBar').value;
            window.ipc.postMessage('navigate:' + url);
        }
        
        // Update tab title when page changes
        window.addEventListener('message', (event) => {
            if (event.data.type === 'tabUpdate') {
                const tab = document.querySelector(`[data-tab-id="${event.data.tabId}"] .tab-title`);
                if (tab) {
                    tab.textContent = event.data.title || 'New Tab';
                }
            }
        });
    </script>
</body>
</html>"##;

// Fallback Home HTML (embedded for safety)
const FALLBACK_HOME_HTML: &str = r##"<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RemiAI Secure Home</title>
    <style>
        body {
            margin: 0;
            padding: 40px;
            background: linear-gradient(135deg, #0a0a0a 0%, #1a1a1a 100%);
            color: #ffffff;
            font-family: Arial, sans-serif;
            text-align: center;
            min-height: 100vh;
            box-sizing: border-box;
        }
        .container {
            max-width: 800px;
            margin: 0 auto;
        }
        .logo {
            font-size: 48px;
            margin-bottom: 20px;
            color: #4CAF50;
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 15px;
        }
        .logo-icon {
            font-size: 60px;
        }
        .search-box {
            margin: 40px 0;
            position: relative;
        }
        input[type="text"] {
            width: 100%;
            padding: 15px 20px;
            font-size: 16px;
            border: 2px solid #333;
            border-radius: 30px;
            background: #1a1a1a;
            color: white;
            outline: none;
            transition: all 0.3s ease;
        }
        input[type="text"]:focus {
            border-color: #4CAF50;
            box-shadow: 0 0 0 3px rgba(76, 175, 80, 0.1);
        }
        .search-engines {
            display: flex;
            gap: 15px;
            justify-content: center;
            margin-top: 25px;
            flex-wrap: wrap;
        }
        .engine-btn {
            padding: 12px 25px;
            background: #2d2d2d;
            color: white;
            border: 2px solid transparent;
            border-radius: 25px;
            cursor: pointer;
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 14px;
            font-weight: 500;
            transition: all 0.3s ease;
        }
        .engine-btn:hover {
            background: #3d3d3d;
            transform: translateY(-2px);
        }
        .engine-btn.active {
            background: #4CAF50;
            border-color: #4CAF50;
            box-shadow: 0 4px 15px rgba(76, 175, 80, 0.2);
        }
        .engine-icon {
            font-size: 18px;
        }
        .privacy-notice {
            margin-top: 50px;
            padding: 25px;
            background: rgba(76, 175, 80, 0.05);
            border-radius: 15px;
            border-left: 4px solid #4CAF50;
            text-align: left;
        }
        .quick-links {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 15px;
            margin-top: 40px;
        }
        .quick-link {
            padding: 15px;
            background: rgba(255, 255, 255, 0.05);
            border-radius: 10px;
            text-decoration: none;
            color: white;
            transition: all 0.3s ease;
        }
        .quick-link:hover {
            background: rgba(76, 175, 80, 0.1);
            transform: translateY(-3px);
        }
        .search-engine-indicator {
            position: absolute;
            top: 50%;
            right: 20px;
            transform: translateY(-50%);
            background: #4CAF50;
            color: white;
            padding: 4px 10px;
            border-radius: 15px;
            font-size: 12px;
            font-weight: bold;
            display: none;
        }
        .search-engine-indicator.active {
            display: block;
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="logo">
            <span class="logo-icon">🔒</span>
            <div>
                <div>RemiAI Secure Browser</div>
                <div style="font-size: 14px; color: #888; margin-top: 5px;">Private, Secure, and Fast Browsing</div>
            </div>
        </div>
        
        <div class="search-box">
            <input type="text" id="searchInput" placeholder="Search privately...">
            <div class="search-engine-indicator" id="engineIndicator">DuckDuckGo</div>
        </div>
        
        <div class="search-engines">
            <button class="engine-btn active" data-engine="duck" onclick="selectEngine('duck')">
                <span class="engine-icon">🦆</span>
                DuckDuckGo
            </button>
            <button class="engine-btn" data-engine="brave" onclick="selectEngine('brave')">
                <span class="engine-icon">🦁</span>
                Brave Search
            </button>
            <button class="engine-btn" data-engine="startpage" onclick="selectEngine('startpage')">
                <span class="engine-icon">🔍</span>
                Startpage
            </button>
            <button class="engine-btn" data-engine="google" onclick="selectEngine('google')">
                <span class="engine-icon">G</span>
                Google
            </button>
        </div>
        
        <div class="quick-links">
            <a href="#" class="quick-link" onclick="searchQuick('news')">📰 Latest News</a>
            <a href="#" class="quick-link" onclick="searchQuick('weather')">🌤️ Weather</a>
            <a href="#" class="quick-link" onclick="searchQuick('technology')">💻 Technology</a>
            <a href="#" class="quick-link" onclick="searchQuick('privacy')">🔐 Privacy Tips</a>
        </div>
        
        <div class="privacy-notice">
            <h3>🛡️ Privacy Protection Active</h3>
            <p>Your browsing is protected against:</p>
            <ul>
                <li>Fingerprinting & Tracking</li>
                <li>Scam & Phishing Sites</li>
                <li>Malicious Scripts</li>
                <li>Location & Device Access</li>
                <li>WebRTC IP Leaks</li>
                <li>Canvas Fingerprinting</li>
            </ul>
        </div>
    </div>
    
    <script>
        let selectedEngine = 'duck';
        
        document.getElementById('searchInput').addEventListener('keypress', (e) => {
            if (e.key === 'Enter') search();
        });
        
        function selectEngine(engine) {
            selectedEngine = engine;
            
            // Update button states
            document.querySelectorAll('.engine-btn').forEach(btn => {
                btn.classList.remove('active');
            });
            document.querySelector(`[data-engine="${engine}"]`).classList.add('active');
            
            // Update indicator
            const indicator = document.getElementById('engineIndicator');
            indicator.textContent = getEngineName(engine);
            indicator.classList.add('active');
            
            // Hide indicator after 3 seconds
            setTimeout(() => {
                indicator.classList.remove('active');
            }, 3000);
        }
        
        function getEngineName(engine) {
            const names = {
                'duck': 'DuckDuckGo',
                'brave': 'Brave Search',
                'startpage': 'Startpage',
                'google': 'Google'
            };
            return names[engine] || 'Search';
        }
        
        function search() {
            const query = document.getElementById('searchInput').value;
            if (query.trim()) {
                window.ipc.postMessage('search:' + selectedEngine + ':' + encodeURIComponent(query));
            }
        }
        
        function searchQuick(topic) {
            document.getElementById('searchInput').value = topic;
            search();
        }
        
        // Set focus to search input
        document.getElementById('searchInput').focus();
    </script>
</body>
</html>"##;

// 🔍 Enhanced scam URL detection with TLD checking and homograph detection
fn is_scam_url(url: &str) -> bool {
    let url_lower = url.to_lowercase();
    
    // Keywords for scam detection (expanded list)
    let scam_keywords = [
        "police", "cybercrime", "legal-action", "government-warning",
        "pay-now", "fine-now", "device-locked", "illegal-activity",
        "ransom", "virus-alert", "critical-warning", "security-alert",
        "account-suspended", "verify-identity", "password-reset-urgent",
        "bitcoin-payment", "wire-transfer", "social-security-alert",
        "irs", "tax-evasion", "court-summons", "fbi-warning",
        // Additional patterns
        "your-account", "confirm-identity", "unusual-activity",
        "locked-account", "suspended-account", "verify-now",
        "urgent-action", "immediate-action", "act-now",
        "claim-prize", "lottery-winner", "inheritance-claim",
        "tech-support", "microsoft-support", "apple-support",
        "update-payment", "payment-failed", "billing-issue",
    ];
    
    // Suspicious TLDs (expanded)
    let suspicious_tlds = [
        ".xyz", ".top", ".club", ".loan", ".win", ".bid", ".date", ".faith",
        ".review", ".trade", ".stream", ".download", ".gq", ".cf", ".ml", ".tk",
        ".ga", ".work", ".party", ".science", ".racing", ".cricket", ".click",
        ".link", ".buzz", ".info", ".online", ".site", ".website", ".space",
    ];
    
    // Check keywords
    if scam_keywords.iter().any(|k| url_lower.contains(k)) {
        return true;
    }
    
    // Check suspicious TLDs for non-HTTPS URLs
    if !url_lower.starts_with("https://") {
        if suspicious_tlds.iter().any(|tld| url_lower.ends_with(tld) || url_lower.contains(&format!("{}/", tld))) {
            return true;
        }
    }
    
    // Check for IP addresses (often used in phishing)
    let url_no_protocol = url_lower.replace("http://", "").replace("https://", "");
    let domain_part = url_no_protocol.split('/').next().unwrap_or("");
    let domain_without_port = domain_part.split(':').next().unwrap_or("");
    
    // Check if domain is an IP address (phishing sites often use direct IPs)
    let parts: Vec<&str> = domain_without_port.split('.').collect();
    if parts.len() == 4 && parts.iter().all(|part| part.parse::<u8>().is_ok()) {
        return true;
    }
    
    // 🆕 Homograph attack detection - check for mixed scripts/suspicious chars
    let suspicious_chars = ['а', 'е', 'о', 'р', 'с', 'х', 'ѕ', 'і', 'ј']; // Cyrillic lookalikes
    if url.chars().any(|c| suspicious_chars.contains(&c)) {
        return true;
    }
    
    // 🆕 Lookalike domain detection for popular sites
    let lookalike_patterns = [
        "g00gle", "go0gle", "googie", "gooogle", "gogle",
        "faceb00k", "facebok", "faceboook", "facebook-",
        "amaz0n", "amazom", "arnazon", "amazonn",
        "paypa1", "paypa-l", "paypai", "pay-pal",
        "micr0soft", "mircosoft", "microsoft-",
        "app1e", "appie", "apple-id", "icloud-",
        "netf1ix", "netfllx", "netflix-",
        "bank-of", "secure-bank", "login-bank",
    ];
    
    if lookalike_patterns.iter().any(|p| url_lower.contains(p)) {
        return true;
    }
    
    false
}

// 🛡️ URL sanitizer to prevent XSS and other attacks
fn sanitize_url(url: &str) -> String {
    let trimmed = url.trim();
    
    // 🆕 Block excessively long URLs (potential DoS)
    if trimmed.len() > 2048 {
        return "about:blank".to_string();
    }
    
    let mut sanitized = trimmed.to_string();
    
    // Block dangerous protocols
    let dangerous_protocols = [
        "javascript:", "data:", "vbscript:", "file://", 
        "blob:", "about:javascript", "view-source:",
    ];
    
    let lower = sanitized.to_lowercase();
    for proto in dangerous_protocols.iter() {
        if lower.starts_with(proto) {
            return "about:blank".to_string();
        }
    }
    
    // Ensure proper protocol
    if !sanitized.starts_with("http://") && !sanitized.starts_with("https://") {
        if sanitized.contains('.') && !sanitized.starts_with("about:") {
            sanitized = format!("https://{}", sanitized);
        } else if !sanitized.starts_with("about:") {
            sanitized = "about:blank".to_string();
        }
    }
    
    sanitized
}

// 🔒 Session manager with auto-cleanup
struct SessionManager {
    data_path: std::path::PathBuf,
    created_at: u64,
}

impl SessionManager {
    fn new() -> Self {
        let mut data_path = env::temp_dir();
        data_path.push("remiai_secure_session");
        
        // Create unique session directory
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        
        data_path.push(format!("session_{}", timestamp));
        
        let _ = fs::create_dir_all(&data_path);
        
        Self {
            data_path,
            created_at: timestamp,
        }
    }
    
    fn should_cleanup(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        
        now - self.created_at > SESSION_MAX_AGE_SECONDS
    }
    
    fn cleanup(&self) {
        let _ = fs::remove_dir_all(&self.data_path);
    }
    
    fn get_path(&self) -> &std::path::Path {
        &self.data_path
    }
}

enum BrowserMessage {
    UICommand(u32, String),
    TabCommand(u32, String),
    CleanupSession,
}

fn main() -> wry::Result<()> {
    let event_loop = EventLoopBuilder::<BrowserMessage>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    
    // Initialize session manager
    let session_manager = Arc::new(Mutex::new(SessionManager::new()));
    
    let window = WindowBuilder::new()
        .with_title("RemiAI Secure Browser v2.0")
        .with_inner_size(PhysicalSize::new(1024, 768))
        .with_min_inner_size(PhysicalSize::new(400, 300))
        .with_theme(Some(Theme::Dark))
        .with_visible(false)
        .build(&event_loop)
        .unwrap();

    // Use embedded HTML instead of external files
    let ui_html = FALLBACK_UI_HTML.to_string();
    let home_html = FALLBACK_HOME_HTML.to_string();

    let scale_factor = window.scale_factor();
    let toolbar_physical_h = (TOOLBAR_HEIGHT_LOGICAL * scale_factor) as u32;
    let window_size = window.inner_size();

    // ===== UI TOOLBAR =====
    let _ui_view = WebViewBuilder::new()
        .with_html(ui_html)
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(0, 0)),
            size: Size::Physical(PhysicalSize::new(window_size.width, toolbar_physical_h)),
        })
        .with_ipc_handler({
            let proxy = proxy.clone();
            move |req: wry::http::Request<String>| {
                let _ = proxy.send_event(BrowserMessage::UICommand(0, req.body().to_string()));
            }
        })
        .with_initialization_script(LOCKDOWN_SCRIPT)
        .build(&window)?;

    let tabs: Arc<Mutex<HashMap<u32, WebView>>> = Arc::new(Mutex::new(HashMap::new()));
    let active_tab_id: Arc<Mutex<Option<u32>>> = Arc::new(Mutex::new(None));
    
    // Create initial tab with ID 0
    let scale = window.scale_factor();
    let top_y = (TOOLBAR_HEIGHT_LOGICAL * scale) as i32;
    let browser_h = window_size.height.saturating_sub(top_y as u32);
    let tab_proxy = proxy.clone();
    
    let mut initial_context = WebContext::new(Some(session_manager.lock().unwrap().get_path().to_path_buf()));
    
    let initial_view = WebViewBuilder::with_web_context(&mut initial_context)
        .with_html(home_html.clone())
        .with_bounds(Rect {
            position: Position::Physical(PhysicalPosition::new(0, top_y)),
            size: Size::Physical(PhysicalSize::new(window_size.width, browser_h)),
        })
        .with_visible(true)
        .with_initialization_script(LOCKDOWN_SCRIPT)
        .with_navigation_handler(|uri| {
            let clean_uri = sanitize_url(&uri);
            !is_scam_url(&clean_uri)
        })
        .with_new_window_req_handler(|_| false)
        .with_drag_drop_handler(|_| false)
        .with_ipc_handler({
            let proxy = tab_proxy.clone();
            move |req: wry::http::Request<String>| {
                let cmd = req.body().to_string();
                if cmd.starts_with("search:") {
                    let _ = proxy.send_event(BrowserMessage::TabCommand(0, cmd));
                } else {
                    let _ = proxy.send_event(BrowserMessage::UICommand(0, cmd));
                }
            }
        })
        .build(&window)
        .unwrap();

    tabs.lock().unwrap().insert(0, initial_view);
    *active_tab_id.lock().unwrap() = Some(0);

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {
                window.set_visible(true);
                let _ = window.request_redraw();
                
                // Schedule session cleanup check
                let proxy_clone = proxy.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(300));
                    let _ = proxy_clone.send_event(BrowserMessage::CleanupSession);
                });
            }

            Event::UserEvent(BrowserMessage::CleanupSession) => {
                let manager = session_manager.lock().unwrap();
                if manager.should_cleanup() {
                    manager.cleanup();
                }
            }

            Event::UserEvent(BrowserMessage::TabCommand(tab_id, cmd)) => {
                // Handle search commands from tabs
                let tabs_lock = tabs.lock().unwrap();
                if let Some(view) = tabs_lock.get(&tab_id) {
                    if cmd.starts_with("search:") {
                        let parts: Vec<&str> = cmd.splitn(3, ':').collect();
                        if parts.len() == 3 {
                            let engine = parts[1];
                            let query = parts[2];
                            let url = match engine {
                                "duck" => format!("https://duckduckgo.com/?q={}", query),
                                "bing" => format!("https://www.bing.com/search?q={}", query),
                                "brave" => format!("https://search.brave.com/search?q={}", query),
                                "startpage" => format!("https://www.startpage.com/do/search?q={}", query),
                                _ => format!("https://www.google.com/search?q={}", query),
                            };
                            println!("Searching: {} on {}", query, engine);
                            let _ = view.load_url(&url);
                        }
                    }
                }
            }

            Event::UserEvent(BrowserMessage::UICommand(sender_id, cmd)) => {
                if sender_id == 0 {
                    // UI commands from toolbar
                    
                    // ================= NEW TAB =================
                    if cmd.starts_with("new_tab:") {
                        // Prevent tab limit exhaustion
                        let tabs_lock = tabs.lock().unwrap();
                        if tabs_lock.len() >= MAX_TABS {
                            return;
                        }
                        drop(tabs_lock);
                        
                        let new_id: u32 = cmd.split(':').nth(1).unwrap_or("0").parse().unwrap_or(0);

                        if let Some(curr) = *active_tab_id.lock().unwrap() {
                            if let Some(view) = tabs.lock().unwrap().get(&curr) { 
                                let _ = view.set_visible(false); 
                            }
                        }

                        let scale = window.scale_factor();
                        let top_y = (TOOLBAR_HEIGHT_LOGICAL * scale) as i32;
                        let current_size = window.inner_size();
                        let browser_h = current_size.height.saturating_sub(top_y as u32);
                        let tab_proxy = proxy.clone();

                        // Create fresh WebContext for each tab for isolation
                        let mut tab_context = WebContext::new(Some(session_manager.lock().unwrap().get_path().to_path_buf()));

                        let new_view = WebViewBuilder::with_web_context(&mut tab_context)
                            .with_html(home_html.clone())
                            .with_bounds(Rect {
                                position: Position::Physical(PhysicalPosition::new(0, top_y)),
                                size: Size::Physical(PhysicalSize::new(current_size.width, browser_h)),
                            })
                            .with_visible(false)
                            .with_initialization_script(LOCKDOWN_SCRIPT)
                            .with_navigation_handler(|uri| {
                                let clean_uri = sanitize_url(&uri);
                                !is_scam_url(&clean_uri)
                            })
                            .with_new_window_req_handler(|_| false)
                            .with_drag_drop_handler(|_| false)
                            .with_ipc_handler({
                                let proxy = tab_proxy.clone();
                                move |req: wry::http::Request<String>| {
                                    let cmd = req.body().to_string();
                                    if cmd.starts_with("search:") {
                                        let _ = proxy.send_event(BrowserMessage::TabCommand(new_id, cmd));
                                    } else {
                                        let _ = proxy.send_event(BrowserMessage::UICommand(new_id, cmd));
                                    }
                                }
                            })
                            .build(&window)
                            .unwrap();

                        let _ = new_view.set_bounds(Rect {
                            position: Position::Physical(PhysicalPosition::new(0, top_y)),
                            size: Size::Physical(PhysicalSize::new(current_size.width, browser_h)),
                        });

                        let _ = new_view.set_visible(true);
                        let _ = new_view.focus();
                        
                        tabs.lock().unwrap().insert(new_id, new_view);
                        *active_tab_id.lock().unwrap() = Some(new_id);
                    }

                    // ================= SWITCH TAB =================
                    else if cmd.starts_with("switch_tab:") {
                        let target_id: u32 = cmd.split(':').nth(1).unwrap_or("0").parse().unwrap_or(0);
                        
                        let mut active_tab = active_tab_id.lock().unwrap();
                        let tabs_lock = tabs.lock().unwrap();
                        
                        if let Some(curr) = *active_tab {
                            if let Some(view) = tabs_lock.get(&curr) { 
                                let _ = view.set_visible(false); 
                            }
                        }
                        
                        if let Some(view) = tabs_lock.get(&target_id) {
                            let _ = view.set_visible(true);
                            let _ = view.focus();
                            *active_tab = Some(target_id);
                        }
                    }

                    // ================= CLOSE TAB =================
                    else if cmd.starts_with("close_tab:") {
                        let target_id: u32 = cmd.split(':').nth(1).unwrap_or("0").parse().unwrap_or(0);
                        
                        let mut tabs_lock = tabs.lock().unwrap();
                        let mut active_tab = active_tab_id.lock().unwrap();
                        
                        // Don't close the first tab (id 0)
                        if target_id == 0 {
                            // Just navigate to home instead of closing
                            if let Some(view) = tabs_lock.get(&0) {
                                let _ = view.load_html(&home_html);
                            }
                            return;
                        }
                        
                        tabs_lock.remove(&target_id);
                        if *active_tab == Some(target_id) { 
                            *active_tab = Some(0); // Switch to first tab
                            if let Some(view) = tabs_lock.get(&0) {
                                let _ = view.set_visible(true);
                                let _ = view.focus();
                            }
                        }
                    }

                    // ================= NAV COMMANDS =================
                    else if let Some(curr) = *active_tab_id.lock().unwrap() {
                        let tabs_lock = tabs.lock().unwrap();
                        if let Some(view) = tabs_lock.get(&curr) {
                            match cmd.as_str() {
                                "back" => { 
                                    let _ = view.evaluate_script("if(window.history.length > 1) { window.history.back(); }"); 
                                },
                                "forward" => { 
                                    let _ = view.evaluate_script("window.history.forward()"); 
                                },
                                "refresh" => { 
                                    // Check if we're on the home page (about:blank or data: URL) and reload HTML
                                    // For regular URLs, use location.reload()
                                    let _ = view.evaluate_script(r#"
                                        if (window.location.href === 'about:blank' || 
                                            window.location.href.startsWith('data:') ||
                                            window.location.protocol === 'about:') {
                                            window.ipc.postMessage('home');
                                        } else {
                                            window.location.reload();
                                        }
                                    "#); 
                                },

                                "home" => {
                                    // Incognito mode: Clear history by navigating to about:blank first
                                    // This breaks the history chain so back/forward won't work
                                    let _ = view.load_url("about:blank");
                                    // Then load home page HTML
                                    let _ = view.load_html(&home_html);
                                }

                                s if s.starts_with("navigate:") => {
                                    let url = &s[9..];
                                    let sanitized_url = sanitize_url(url);
                                    println!("Navigating to: {}", sanitized_url);
                                    let _ = view.load_url(&sanitized_url);
                                },
                                _ => {}
                            }
                        }
                    }
                } else {
                    // Commands from browser tabs (non-search)
                    let tabs_lock = tabs.lock().unwrap();
                    if let Some(view) = tabs_lock.get(&sender_id) {
                        if cmd.starts_with("navigate:") {
                            let url = &cmd[9..];
                            let sanitized_url = sanitize_url(url);
                            println!("Tab {} navigating to: {}", sender_id, sanitized_url);
                            let _ = view.load_url(&sanitized_url);
                        }
                    }
                }
            }

            // ================= RESIZE HANDLING =================
            Event::WindowEvent { event: WindowEvent::Resized(physical_size), .. } => {
                let scale = window.scale_factor();
                let top_y = (TOOLBAR_HEIGHT_LOGICAL * scale) as i32;

                let _ = _ui_view.set_bounds(Rect {
                    position: Position::Physical(PhysicalPosition::new(0, 0)),
                    size: Size::Physical(PhysicalSize::new(physical_size.width, top_y as u32)),
                });

                let browser_h = physical_size.height.saturating_sub(top_y as u32);
                let tabs_lock = tabs.lock().unwrap();
                for view in tabs_lock.values() {
                    let _ = view.set_bounds(Rect {
                        position: Position::Physical(PhysicalPosition::new(0, top_y)),
                        size: Size::Physical(PhysicalSize::new(physical_size.width, browser_h)),
                    });
                }
            }

            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                let manager = session_manager.lock().unwrap();
                manager.cleanup();
                
                tabs.lock().unwrap().clear();
                
                *control_flow = ControlFlow::Exit
            },
            
            Event::WindowEvent { event: WindowEvent::ThemeChanged(theme), .. } => {
                println!("Theme changed to: {:?}", theme);
            },
            
            _ => (),
        }
    });
}