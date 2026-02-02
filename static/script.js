const API_BASE = window.location.origin;

// Tab navigation
function openTab(tabName) {
    const tabs = document.querySelectorAll('.tab-content');
    const buttons = document.querySelectorAll('.tab-button');
    
    tabs.forEach(tab => tab.classList.remove('active'));
    buttons.forEach(btn => btn.classList.remove('active'));
    
    document.getElementById(tabName).classList.add('active');
    event.target.classList.add('active');
}

// Show/hide loading
function showLoading() {
    document.getElementById('loading').classList.add('active');
}

function hideLoading() {
    document.getElementById('loading').classList.remove('active');
}

// Email OSINT
async function scanEmail(event) {
    event.preventDefault();
    const email = document.getElementById('email-input').value;
    const resultsDiv = document.getElementById('email-results');
    
    showLoading();
    resultsDiv.innerHTML = '';
    
    try {
        const response = await fetch(`${API_BASE}/api/email`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ email })
        });
        
        const data = await response.json();
        hideLoading();
        
        resultsDiv.innerHTML = `
            <div class="result-card">
                <h3>Email Analysis <span class="status ${data.valid_format ? 'success' : 'danger'}">${data.valid_format ? 'Valid' : 'Invalid'}</span></h3>
                <div class="result-item">
                    <div class="label">Email:</div>
                    <div class="value">${data.email}</div>
                </div>
                <div class="result-item">
                    <div class="label">Format Valid:</div>
                    <div class="value">${data.valid_format ? '✅ Yes' : '❌ No'}</div>
                </div>
                <div class="result-item">
                    <div class="label">Domain Exists:</div>
                    <div class="value">${data.domain_exists ? '✅ Yes' : '❌ No'}</div>
                </div>
                ${data.mx_records.length > 0 ? `
                <div class="result-item">
                    <div class="label">MX Records:</div>
                    <div class="value">${data.mx_records.join(', ')}</div>
                </div>` : ''}
                <div class="result-item">
                    <div class="label">Disposable:</div>
                    <div class="value">${data.disposable ? '⚠️ Yes' : '✅ No'}</div>
                </div>
                ${data.breaches.length > 0 ? `
                <div class="result-item">
                    <div class="label">Data Breaches:</div>
                    <div class="value" style="color: var(--danger)">⚠️ Found in ${data.breaches.length} breaches: ${data.breaches.slice(0, 5).join(', ')}</div>
                </div>` : ''}
                ${data.social_profiles.length > 0 ? `
                <div class="result-item">
                    <div class="label">Social Profiles:</div>
                    <div class="value">${data.social_profiles.map(p => `<a href="${p.url}" target="_blank">${p.name}</a>`).join(', ')}</div>
                </div>` : ''}
            </div>
        `;
    } catch (error) {
        hideLoading();
        resultsDiv.innerHTML = `<div class="error">Error: ${error.message}</div>`;
    }
}

// Domain OSINT
async function scanDomain(event) {
    event.preventDefault();
    const domain = document.getElementById('domain-input').value;
    const resultsDiv = document.getElementById('domain-results');
    
    showLoading();
    resultsDiv.innerHTML = '';
    
    try {
        const response = await fetch(`${API_BASE}/api/domain`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ domain })
        });
        
        const data = await response.json();
        hideLoading();
        
        let html = `<div class="result-card"><h3>Domain Information</h3>`;
        
        if (data.whois && data.whois.registrar !== 'N/A') {
            html += `
                <div class="result-item">
                    <div class="label">Registrar:</div>
                    <div class="value">${data.whois.registrar}</div>
                </div>
                <div class="result-item">
                    <div class="label">Created:</div>
                    <div class="value">${data.whois.creation_date}</div>
                </div>
                <div class="result-item">
                    <div class="label">Expires:</div>
                    <div class="value">${data.whois.expiration_date}</div>
                </div>
            `;
        }
        
        if (data.dns_records) {
            for (const [type, records] of Object.entries(data.dns_records)) {
                if (records.length > 0 && !records[0].startsWith('Error')) {
                    html += `
                        <div class="result-item">
                            <div class="label">${type} Records:</div>
                            <div class="value">${records.slice(0, 3).join(', ')}</div>
                        </div>
                    `;
                }
            }
        }
        
        html += `</div>`;
        
        if (data.subdomains && data.subdomains.length > 0) {
            html += `
                <div class="result-card">
                    <h3>Subdomains <span class="status success">${data.subdomains.length} found</span></h3>
                    <div class="platform-list">
                        ${data.subdomains.map(sub => `<div class="platform-item found"><div class="platform-icon"></div><span>${sub}</span></div>`).join('')}
                    </div>
                </div>
            `;
        }
        
        if (data.web_technologies && data.web_technologies.length > 0) {
            html += `
                <div class="result-card">
                    <h3>Web Technologies</h3>
                    <div class="platform-list">
                        ${data.web_technologies.map(tech => `<div class="platform-item found"><div class="platform-icon"></div><span>${tech}</span></div>`).join('')}
                    </div>
                </div>
            `;
        }
        
        resultsDiv.innerHTML = html;
    } catch (error) {
        hideLoading();
        resultsDiv.innerHTML = `<div class="error">Error: ${error.message}</div>`;
    }
}

// Username Search
async function searchUsername(event) {
    event.preventDefault();
    const username = document.getElementById('username-input').value;
    const resultsDiv = document.getElementById('username-results');
    
    showLoading();
    resultsDiv.innerHTML = '';
    
    try {
        const response = await fetch(`${API_BASE}/api/username`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username })
        });
        
        const data = await response.json();
        hideLoading();
        
        let html = `
            <div class="result-card">
                <h3>Username: ${data.username} <span class="status success">${data.platforms_found.length} profiles found</span></h3>
            </div>
        `;
        
        if (data.platforms_found.length > 0) {
            html += `
                <div class="result-card">
                    <h3>Found Profiles</h3>
                    <div class="platform-list">
                        ${data.platforms_found.map(p => `
                            <div class="platform-item found">
                                <div class="platform-icon"></div>
                                <div>
                                    <strong>${p.name}</strong><br>
                                    <a href="${p.url}" target="_blank">${p.url}</a>
                                </div>
                            </div>
                        `).join('')}
                    </div>
                </div>
            `;
        }
        
        resultsDiv.innerHTML = html;
    } catch (error) {
        hideLoading();
        resultsDiv.innerHTML = `<div class="error">Error: ${error.message}</div>`;
    }
}

// IP Intelligence
async function scanIP(event) {
    event.preventDefault();
    const ip = document.getElementById('ip-input').value;
    const resultsDiv = document.getElementById('ip-results');
    
    showLoading();
    resultsDiv.innerHTML = '';
    
    try {
        const response = await fetch(`${API_BASE}/api/ip`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip, skip_portscan: true })
        });
        
        const data = await response.json();
        hideLoading();
        
        let html = `<div class="result-card"><h3>IP Information</h3>`;
        
        if (data.geolocation && Object.keys(data.geolocation).length > 0) {
            const geo = data.geolocation;
            html += `
                <div class="result-item">
                    <div class="label">IP Address:</div>
                    <div class="value">${data.ip}</div>
                </div>
                <div class="result-item">
                    <div class="label">Location:</div>
                    <div class="value">${geo.city}, ${geo.region}, ${geo.country}</div>
                </div>
                <div class="result-item">
                    <div class="label">Coordinates:</div>
                    <div class="value">${geo.lat}, ${geo.lon}</div>
                </div>
                <div class="result-item">
                    <div class="label">ISP:</div>
                    <div class="value">${geo.isp}</div>
                </div>
                <div class="result-item">
                    <div class="label">Organization:</div>
                    <div class="value">${geo.org}</div>
                </div>
                <div class="result-item">
                    <div class="label">Timezone:</div>
                    <div class="value">${geo.timezone}</div>
                </div>
            `;
        }
        
        if (data.reverse_dns) {
            html += `
                <div class="result-item">
                    <div class="label">Reverse DNS:</div>
                    <div class="value">${data.reverse_dns}</div>
                </div>
            `;
        }
        
        html += `</div>`;
        resultsDiv.innerHTML = html;
    } catch (error) {
        hideLoading();
        resultsDiv.innerHTML = `<div class="error">Error: ${error.message}</div>`;
    }
}

// Social Media Search
async function scanSocial(event) {
    event.preventDefault();
    const username = document.getElementById('social-input').value;
    const resultsDiv = document.getElementById('social-results');
    
    showLoading();
    resultsDiv.innerHTML = '';
    
    try {
        const response = await fetch(`${API_BASE}/api/social`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username })
        });
        
        const data = await response.json();
        hideLoading();
        
        let html = '';
        
        for (const [platform, info] of Object.entries(data.profiles)) {
            if (info.exists) {
                html += `
                    <div class="result-card">
                        <h3>${platform.charAt(0).toUpperCase() + platform.slice(1)} <span class="status success">Found</span></h3>
                        ${info.url ? `<div class="result-item"><div class="label">Profile:</div><div class="value"><a href="${info.url}" target="_blank">${info.url}</a></div></div>` : ''}
                        ${info.name ? `<div class="result-item"><div class="label">Name:</div><div class="value">${info.name}</div></div>` : ''}
                        ${info.bio ? `<div class="result-item"><div class="label">Bio:</div><div class="value">${info.bio}</div></div>` : ''}
                        ${info.location ? `<div class="result-item"><div class="label">Location:</div><div class="value">${info.location}</div></div>` : ''}
                        ${info.followers !== undefined ? `<div class="result-item"><div class="label">Followers:</div><div class="value">${info.followers}</div></div>` : ''}
                        ${info.public_repos !== undefined ? `<div class="result-item"><div class="label">Public Repos:</div><div class="value">${info.public_repos}</div></div>` : ''}
                        ${info.karma !== undefined ? `<div class="result-item"><div class="label">Karma:</div><div class="value">${info.karma}</div></div>` : ''}
                    </div>
                `;
            }
        }
        
        if (!html) {
            html = '<div class="error">No social media profiles found for this username.</div>';
        }
        
        resultsDiv.innerHTML = html;
    } catch (error) {
        hideLoading();
        resultsDiv.innerHTML = `<div class="error">Error: ${error.message}</div>`;
    }
}
