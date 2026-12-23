/* UAA 管理后台前端（单页，无依赖） */
(function () {
  'use strict';
  var token = sessionStorage.getItem('uaa_admin_token') || '';
  var me = null;
  var tab = 'users';

  function $(id) { return document.getElementById(id); }
  function toast(msg) {
    var t = $('toast'); t.textContent = msg; t.classList.add('show');
    setTimeout(function () { t.classList.remove('show'); }, 2200);
  }
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function api(method, path, body) {
    var opt = { method: method, headers: { 'Content-Type': 'application/json' } };
    if (token) opt.headers['Authorization'] = 'Bearer ' + token;
    if (body !== undefined) opt.body = JSON.stringify(body);
    return fetch('/api/v1/' + path, opt).then(function (r) {
      return r.json().then(function (j) { j.__status = r.status; return j; });
    });
  }

  /* ---------- 登录 ---------- */
  function renderLogin() {
    $('who').textContent = ''; $('btnLogout').style.display = 'none';
    var hint = '';
    try { if (sessionStorage.getItem('uaa_pwd_changed') === '1') { hint = '<div style="background:#dcfce7;color:#166534;font-size:12px;border-radius:8px;padding:8px 10px;margin-bottom:10px">✅ 密码已修改，请用新密码重新登录</div>'; sessionStorage.removeItem('uaa_pwd_changed'); } } catch(e) {}
    $('app').innerHTML = '<div class="loginbox"><h2>UAA 管理后台登录</h2>' + hint
      + '<div class="row" style="margin-bottom:10px"><input id="lu" placeholder="管理员账号（admin）" style="flex:1"></div>'
      + '<div class="row" style="margin-bottom:10px"><input id="lp" type="password" placeholder="密码" style="flex:1"></div>'
      + '<button class="btn pri" id="lbtn" style="width:100%;padding:9px">登 录</button>'
      + '<div style="font-size:11px;color:#94a3b8;margin-top:10px;text-align:center">初始管理员 admin / Admin@12345（首次登录须改密）</div></div>';
    $('lbtn').onclick = function () {
      api('POST', 'admin/login', { username: $('lu').value.trim(), password: $('lp').value }).then(function (j) {
        if (j.code === 0) {
          token = j.data.token; sessionStorage.setItem('uaa_admin_token', token);
          me = j.data; render();
          return;
        }
        // 首次登录 / 密码过期 → 跳转到 UAA 统一改密页，改完回到管理后台
        if (j.code === '40304' || j.mustChangePwd) {
          toast('首次登录须修改密码，正在跳转改密页…');
          location.href = j.redirect || '/change-password?next=' + encodeURIComponent('/admin');
          return;
        }
        toast(j.message || '登录失败');
      });
    };
  }

  /* ---------- 主框架 ---------- */
  function render() {
    var roles = (me && me.roles) || [];
    $('who').textContent = (me && me.user ? (me.user.displayName || me.user.username) : '') + '（' + roles.join(',') + '）';
    $('btnLogout').style.display = 'inline-block';
    var tabs = ['users', 'apps', 'sessions', 'logs'];
    var names = { users: '用户管理', apps: '应用接入', sessions: '在线会话', logs: '审计日志' };
    var html = '<div class="tabs">';
    tabs.forEach(function (t) {
      html += '<button class="' + (tab === t ? 'on' : '') + '" onclick="__uaaTab(\'' + t + '\')">' + names[t] + '</button>';
    });
    html += '</div><div id="tabview"></div>';
    $('app').innerHTML = html;
    if (tab === 'users') renderUsers();
    else if (tab === 'apps') renderApps();
    else if (tab === 'sessions') renderSessions();
    else renderLogs();
  }
  window.__uaaTab = function (t) { tab = t; render(); };

  /* ---------- 用户管理 ---------- */
  function renderUsers() {
    api('GET', 'users?size=100').then(function (j) {
      if (j.code !== 0) { if (j.__status === 401) { renderLogin(); } return; }
      var list = j.data.list || [];
      var html = '<div class="card"><div class="row" style="margin-bottom:10px">'
        + '<input id="searchKw" placeholder="搜索 姓名/登录名/工号/手机" style="flex:1">'
        + '<button class="btn" id="btnSearch">搜索</button>'
        + '<button class="btn pri" id="btnNewUser">+ 新增用户</button>'
        + '</div><table><tr><th>ID</th><th>登录名</th><th>姓名</th><th>sub</th><th>手机</th><th>状态</th><th>操作</th></tr>';
      list.forEach(function (u) {
        html += '<tr><td>' + u.id + '</td><td>' + esc(u.username) + '</td><td>' + esc(u.displayName) + '</td><td style="font-size:11px">' + esc(u.sub) + '</td><td>' + esc(u.mobile || '') + '</td>'
          + '<td><span class="tag s' + u.status + '">' + esc(u.statusText) + '</span></td>'
          + '<td>'
          + (u.status === 1 ? '<button class="btn" onclick="__uaaStatus(' + u.id + ',\'disable\')">停用</button> ' : '')
          + (u.status === 3 ? '<button class="btn" onclick="__uaaStatus(' + u.id + ',\'enable\')">启用</button> ' : '')
          + (u.status === 2 ? '<button class="btn" onclick="__uaaStatus(' + u.id + ',\'unlock\')">解锁</button> ' : '')
          + '<button class="btn" onclick="__uaaReset(' + u.id + ')">重置密码</button> '
          + '<button class="btn dan" onclick="__uaaDel(' + u.id + ')">删除</button>'
          + '</td></tr>';
      });
      html += '</table></div>';
      if (list.length === 0) html += '<div class="card">暂无用户</div>';
      $('tabview').innerHTML = html;
      $('btnSearch').onclick = function () { toast('搜索已按全部用户展示（可扩展）'); };
      $('btnNewUser').onclick = newUserDialog;
    });
  }
  function newUserDialog() {
    $('tabview').insertAdjacentHTML('afterbegin', '<div class="card" id="newUserCard"><b>新增用户</b><div class="row" style="margin-top:8px">'
      + '<input id="nu_username" placeholder="登录名(4-32位)" style="width:150px">'
      + '<input id="nu_name" placeholder="姓名" style="width:110px">'
      + '<input id="nu_mobile" placeholder="手机号(可选)" style="width:130px">'
      + '<input id="nu_email" placeholder="邮箱(可选)" style="width:150px">'
      + '<input id="nu_pwd" placeholder="初始密码(留空用默认)" style="width:160px">'
      + '<button class="btn pri" id="nu_submit">创建</button></div></div>');
    $('nu_submit').onclick = function () {
      api('POST', 'users', {
        username: $('nu_username').value.trim(), displayName: $('nu_name').value.trim(),
        mobile: $('nu_mobile').value.trim(), email: $('nu_email').value.trim(),
        initialPassword: $('nu_pwd').value.trim()
      }).then(function (j) {
        if (j.code === 0) { toast('创建成功，初始密码：' + (j.data.initialPassword || '（已设置）')); renderUsers(); }
        else toast(j.message || '创建失败');
      });
    };
  }
  window.__uaaStatus = function (id, action) { api('PATCH', 'users/' + id + '/status', { action: action }).then(function (j) { if (j.code === 0) { toast('操作成功'); renderUsers(); } else toast(j.message || '失败'); }); };
  window.__uaaReset = function (id) { api('POST', 'users/' + id + '/reset-password', { mode: 'temp' }).then(function (j) { if (j.code === 0) alert('临时密码（仅显示一次）：' + j.data.tempPassword); else toast(j.message || '失败'); }); };
  window.__uaaDel = function (id) { if (!confirm('确定删除该用户（逻辑删除）？')) return; api('DELETE', 'users/' + id).then(function (j) { if (j.code === 0) { toast('已删除'); renderUsers(); } else toast(j.message || '失败'); }); };

  /* ---------- 应用管理 ---------- */
  function renderApps() {
    api('GET', 'apps').then(function (j) {
      if (j.code !== 0) { if (j.__status === 401) renderLogin(); return; }
      var list = j.data.list || [];
      var html = '<div class="card"><div class="row" style="margin-bottom:10px"><b>接入应用</b><span style="flex:1"></span><button class="btn pri" id="btnNewApp">+ 注册应用</button></div>'
        + '<table><tr><th>ID</th><th>应用编码</th><th>名称</th><th>回调地址</th><th>登出回调</th><th>状态</th><th>操作</th></tr>';
      list.forEach(function (a) {
        html += '<tr><td>' + a.id + '</td><td>' + esc(a.appCode) + '</td><td>' + esc(a.appName) + '</td><td style="font-size:11px">' + esc((a.redirectUris || []).join('\n')) + '</td><td style="font-size:11px">' + esc((a.postLogoutUris || []).join('\n')) + '</td>'
          + '<td><span class="tag ' + (a.status === 1 ? 's1' : 's3') + '">' + (a.status === 1 ? '启用' : '停用') + '</span></td>'
          + '<td><button class="btn" onclick="__uaaRotate(' + a.id + ')">轮换密钥</button></td></tr>';
      });
      html += '</table></div>';
      $('tabview').innerHTML = html;
      $('btnNewApp').onclick = function () {
        $('tabview').insertAdjacentHTML('afterbegin', '<div class="card"><b>注册应用</b><div class="row" style="margin-top:8px">'
          + '<input id="na_code" placeholder="应用编码(如 erp-system)" style="width:170px">'
          + '<input id="na_name" placeholder="应用名称" style="width:130px">'
          + '<input id="na_redirect" placeholder="回调地址(完整URL,逗号分隔)" style="width:280px">'
          + '<input id="na_logout" placeholder="登出回调(可选)" style="width:170px">'
          + '<button class="btn pri" id="na_submit">创建</button></div></div>');
        $('na_submit').onclick = function () {
          api('POST', 'apps', {
            appCode: $('na_code').value.trim(), appName: $('na_name').value.trim(),
            redirectUris: $('na_redirect').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean),
            postLogoutUris: $('na_logout').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean)
          }).then(function (j) {
            if (j.code === 0) { alert('应用已创建\nclient_id: ' + j.data.clientId + '\nclient_secret（仅显示一次）: ' + j.data.clientSecret); renderApps(); }
            else toast(j.message || '失败');
          });
        };
      };
    });
  }
  window.__uaaRotate = function (id) { api('POST', 'apps/' + id + '/secret/rotate').then(function (j) { if (j.code === 0) alert('新密钥（仅显示一次）: ' + j.data.clientSecret); else toast(j.message || '失败'); }); };

  /* ---------- 在线会话 ---------- */
  function renderSessions() {
    api('GET', 'sessions').then(function (j) {
      if (j.code !== 0) { if (j.__status === 401) renderLogin(); return; }
      var list = j.data.list || [];
      var html = '<div class="card"><b>在线会话（' + list.length + '）</b><table><tr><th>用户</th><th>应用</th><th>IP</th><th>最近活跃</th><th>操作</th></tr>';
      list.forEach(function (s) {
        html += '<tr><td>' + esc(s.displayName + '(' + s.username + ')') + '</td><td>' + esc(s.appCode || '-') + '</td><td>' + esc(s.ip) + '</td><td>' + esc(s.lastActiveAt) + '</td>'
          + '<td><button class="btn dan" onclick="__uaaKick(\'' + s.sessionId + '\')">强制下线</button></td></tr>';
      });
      html += '</table></div>';
      $('tabview').innerHTML = html;
    });
  }
  window.__uaaKick = function (sid) { api('DELETE', 'sessions/' + sid).then(function (j) { if (j.code === 0) { toast('已强制下线'); renderSessions(); } else toast(j.message || '失败'); }); };

  /* ---------- 审计日志 ---------- */
  function renderLogs() {
    api('GET', 'logs/audit?size=50').then(function (j) {
      if (j.code !== 0) { if (j.__status === 401) renderLogin(); return; }
      var list = j.data.list || [];
      var html = '<div class="card"><b>操作审计（最近 50 条）</b><table><tr><th>时间</th><th>操作人ID</th><th>动作</th><th>对象</th><th>IP</th></tr>';
      list.forEach(function (x) {
        html += '<tr><td>' + esc(x.created_at) + '</td><td>' + esc(x.operator_id) + '</td><td>' + esc(x.action) + '</td><td>' + esc(x.target_type + ':' + (x.target_id || '')) + '</td><td>' + esc(x.ip) + '</td></tr>';
      });
      html += '</table></div>';
      $('tabview').innerHTML = html;
    });
  }

  /* ---------- 启动 ---------- */
  $('btnLogout').onclick = function () { token = ''; sessionStorage.removeItem('uaa_admin_token'); me = null; renderLogin(); };
  if (token) {
    api('GET', 'me').then(function (j) {
      if (j.code === 0 && j.data.user) { me = { user: j.data.user, roles: j.data.roles }; render(); }
      else renderLogin();
    });
  } else renderLogin();
})();
