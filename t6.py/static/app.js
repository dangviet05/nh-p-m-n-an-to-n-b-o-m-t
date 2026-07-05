document.addEventListener('DOMContentLoaded', () => {
    const tabs = document.querySelectorAll('.nav-tab');
    const contents = document.querySelectorAll('.tab-content');
    const registerForm = document.getElementById('register-form');
    const loginForm = document.getElementById('login-form');
    const changePwdForm = document.getElementById('change-pwd-form');
    const regFeedback = document.getElementById('reg-feedback');
    const loginFeedback = document.getElementById('login-feedback');
    const changePwdFeedback = document.getElementById('change-pwd-feedback');
    const btnRunBenchmark = document.getElementById('btn-run-benchmark');
    const benchmarkLoader = document.getElementById('benchmark-loader');
    const benchmarkResults = document.getElementById('benchmark-results');
    const strengthFill = document.getElementById('strength-fill');
    const strengthText = document.getElementById('strength-text');
    const algoHelperText = document.getElementById('algo-helper-text');
    const regAlgo = document.getElementById('reg-algo');
    const lockoutWidget = document.getElementById('lockout-widget');
    const lockoutTimer = document.getElementById('lockout-timer');
    const lockoutBar = document.getElementById('lockout-bar');
    const usersTable = document.getElementById('users-table');
    const logsTable = document.getElementById('logs-table');
    const btnClearDb = document.getElementById('btn-clear-db');
    const btnRefreshDb = document.getElementById('btn-refresh-db');
    const progressBar = document.getElementById('lockout-bar');

    const tabMap = {
        'auth-tab': 'Trung tâm Xác thực',
        'profile-tab': 'Đổi Mật khẩu',
        'admin-tab': 'Giám sát DB',
        'analysis-tab': 'Kiểm tra Hiệu năng'
    };

    function switchTab(targetId) {
        tabs.forEach(tab => tab.classList.toggle('active', tab.dataset.tab === targetId));
        contents.forEach(content => content.classList.toggle('active', content.id === targetId));
    }

    tabs.forEach(tab => {
        tab.addEventListener('click', () => switchTab(tab.dataset.tab));
    });

    document.querySelectorAll('.toggle-password').forEach(toggle => {
        toggle.addEventListener('click', () => {
            const target = document.getElementById(toggle.dataset.target);
            if (!target) return;
            target.type = target.type === 'password' ? 'text' : 'password';
            toggle.classList.toggle('fa-eye-slash');
            toggle.classList.toggle('fa-eye');
        });
    });

    function setFeedback(element, message, type = 'success') {
        element.textContent = message;
        element.classList.remove('success', 'error');
        element.classList.add(type);
    }

    function clearFeedback(element) {
        element.textContent = '';
        element.classList.remove('success', 'error');
    }

    function evaluatePasswordStrength(password) {
        let score = 0;
        if (password.length >= 8) score += 1;
        if (/[A-Z]/.test(password)) score += 1;
        if (/[a-z]/.test(password)) score += 1;
        if (/[0-9]/.test(password)) score += 1;
        if (/[^A-Za-z0-9]/.test(password)) score += 1;
        return score;
    }

    const updateStrength = () => {
        const value = document.getElementById('reg-password').value;
        const score = evaluatePasswordStrength(value);
        const percent = Math.min(100, score * 20);
        strengthFill.style.width = `${percent}%`;
        strengthFill.style.backgroundColor = score <= 2 ? 'var(--color-danger)' : score === 3 ? 'var(--color-warning)' : 'var(--color-success)';
        strengthText.textContent = score <= 2 ? 'Độ mạnh: Yếu' : score === 3 ? 'Độ mạnh: Trung bình' : 'Độ mạnh: Mạnh';
    };

    document.getElementById('reg-password').addEventListener('input', updateStrength);

    regAlgo.addEventListener('change', () => {
        const algo = regAlgo.value;
        if (algo === 'bcrypt') {
            algoHelperText.textContent = 'Sử dụng cơ chế adaptive hashing dựa trên Blowfish. Chống bẻ khóa GPU cực tốt.';
        } else if (algo === 'argon2id') {
            algoHelperText.textContent = 'Argon2id bảo vệ tốt nhất chống lại GPU/ASIC bằng cách sử dụng thời gian và bộ nhớ.';
        } else {
            algoHelperText.textContent = 'PBKDF2 với HMAC-SHA256; phù hợp với chuẩn bảo mật và dễ triển khai.';
        }
    });

    async function fetchJson(url, data) {
        const response = await fetch(url, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(data)
        });
        return response.json().then(body => ({ ok: response.ok, body }));
    }

    registerForm.addEventListener('submit', async event => {
        event.preventDefault();
        clearFeedback(regFeedback);
        const payload = {
            username: document.getElementById('reg-username').value.trim(),
            password: document.getElementById('reg-password').value,
            algo: regAlgo.value
        };
        const { ok, body } = await fetchJson('/api/register', payload);
        if (ok) {
            setFeedback(regFeedback, body.message, 'success');
            registerForm.reset();
            updateStrength();
            await refreshDatabase();
        } else {
            setFeedback(regFeedback, body.error || 'Đăng ký thất bại', 'error');
        }
    });

    loginForm.addEventListener('submit', async event => {
        event.preventDefault();
        clearFeedback(loginFeedback);
        const payload = {
            username: document.getElementById('login-username').value.trim(),
            password: document.getElementById('login-password').value
        };
        const { ok, body } = await fetchJson('/api/login', payload);
        if (ok) {
            setFeedback(loginFeedback, body.reason || 'Đăng nhập thành công', 'success');
            lockoutWidget.classList.add('hidden');
        } else {
            setFeedback(loginFeedback, body.reason || 'Đăng nhập không thành công', 'error');
            if (body.locked_until) {
                lockoutWidget.classList.remove('hidden');
                startLockoutTimer(body.locked_until);
            }
        }
    });

    changePwdForm.addEventListener('submit', async event => {
        event.preventDefault();
        clearFeedback(changePwdFeedback);
        const payload = {
            username: document.getElementById('chg-username').value.trim(),
            current_password: document.getElementById('chg-current-password').value,
            new_password: document.getElementById('chg-new-password').value,
            new_algo: document.getElementById('chg-new-algo').value
        };
        const { ok, body } = await fetchJson('/api/change-password', payload);
        if (ok) {
            setFeedback(changePwdFeedback, body.message, 'success');
            changePwdForm.reset();
        } else {
            setFeedback(changePwdFeedback, body.error || 'Thay đổi mật khẩu thất bại', 'error');
        }
    });

    function updateChartBar(barId, value) {
        const bar = document.getElementById(barId);
        if (!bar) return;
        const numeric = Math.min(100, Number(value));
        bar.style.width = `${numeric}%`;
    }

    function startLockoutTimer(lockedUntil) {
        const endTime = new Date(lockedUntil);
        const update = () => {
            const now = new Date();
            const diffMs = endTime - now;
            if (diffMs <= 0) {
                lockoutWidget.classList.add('hidden');
                lockoutBar.style.width = '100%';
                lockoutTimer.textContent = '0s';
                return;
            }
            const seconds = Math.ceil(diffMs / 1000);
            lockoutTimer.textContent = `${seconds}s`;
            const width = Math.max(0, Math.min(100, (diffMs / 60000) * 100));
            lockoutBar.style.width = `${width}%`;
            requestAnimationFrame(update);
        };
        update();
    }

    async function refreshDatabase() {
        const response = await fetch('/api/db-state');
        if (!response.ok) return;
        const data = await response.json();
        renderUsers(data.users || []);
        renderLogs(data.logs || []);
    }

    function renderUsers(users) {
        const tbody = usersTable.querySelector('tbody');
        if (!tbody) return;
        tbody.innerHTML = '';
        if (!users.length) {
            tbody.innerHTML = '<tr><td colspan="8" class="text-center text-muted">Không có tài khoản nào trong cơ sở dữ liệu. Hãy đăng ký để xem bản ghi tại đây.</td></tr>';
            return;
        }
        users.forEach(user => {
            const row = document.createElement('tr');
            row.innerHTML = `
                <td>${user.id}</td>
                <td>${user.username}</td>
                <td><span class="badge badge-${user.algo === 'bcrypt' ? 'bcrypt' : user.algo === 'argon2id' ? 'argon' : 'pbkdf'}">${user.algo}</span></td>
                <td class="hash-cell">${user.salt}</td>
                <td class="hash-cell">${user.password_hash}</td>
                <td>${user.failed_attempts}</td>
                <td>${user.locked_until || '-'}</td>
                <td><button class="btn btn-small btn-secondary" data-username="${user.username}" type="button">Mở khóa</button></td>
            `;
            row.querySelector('button')?.addEventListener('click', async () => {
                await fetchJson('/api/unlock-user', { username: user.username });
                await refreshDatabase();
            });
            tbody.appendChild(row);
        });
    }

    function renderLogs(logs) {
        const tbody = logsTable.querySelector('tbody');
        if (!tbody) return;
        tbody.innerHTML = '';
        if (!logs.length) {
            tbody.innerHTML = '<tr><td colspan="6" class="text-center text-muted">Chưa có nhật ký hoạt động nào được ghi lại. Thử đăng ký hoặc đăng nhập.</td></tr>';
            return;
        }
        logs.forEach(log => {
            const row = document.createElement('tr');
            row.innerHTML = `
                <td>${log.id}</td>
                <td>${log.timestamp}</td>
                <td>${log.username}</td>
                <td>${log.ip_address || '-'}</td>
                <td>${log.status}</td>
                <td>${log.reason || '-'}</td>
            `;
            tbody.appendChild(row);
        });
    }

    btnClearDb.addEventListener('click', async () => {
        const confirmed = confirm('Xóa toàn bộ cơ sở dữ liệu? Hành động này không thể hoàn tác.');
        if (!confirmed) return;
        const { ok, body } = await fetchJson('/api/reset-db', {});
        if (ok) {
            await refreshDatabase();
            alert(body.message || 'Đã xóa DB.');
        }
    });

    btnRefreshDb.addEventListener('click', async () => {
        await refreshDatabase();
    });

    btnRunBenchmark.addEventListener('click', async () => {
        benchmarkLoader.classList.remove('hidden');
        benchmarkResults.classList.add('hidden');
        try {
            const response = await fetch('/api/benchmark');
            const data = await response.json();
            document.getElementById('val-sha256').textContent = `${Number(data.sha256 || 0).toFixed(3)} ms`;
            document.getElementById('val-pbkdf2').textContent = `${Number(data.pbkdf2 || 0).toFixed(3)} ms`;
            document.getElementById('val-bcrypt').textContent = data.bcrypt >= 0 ? `${Number(data.bcrypt).toFixed(3)} ms` : 'Unavailable';
            document.getElementById('val-argon2').textContent = data.argon2id >= 0 ? `${Number(data.argon2id).toFixed(3)} ms` : 'Unavailable';
            updateChartBar('bar-sha256', Math.min(100, Number(data.sha256 || 0) / 5));
            updateChartBar('bar-pbkdf2', Math.min(100, Number(data.pbkdf2 || 0) / 10));
            if (data.bcrypt >= 0) updateChartBar('bar-bcrypt', Math.min(100, Number(data.bcrypt || 0) / 10));
            if (data.argon2id >= 0) updateChartBar('bar-argon2', Math.min(100, Number(data.argon2id || 0) / 10));
        } finally {
            benchmarkLoader.classList.add('hidden');
            benchmarkResults.classList.remove('hidden');
        }
    });

    refreshDatabase();
});