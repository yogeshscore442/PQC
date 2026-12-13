/**
 * QUANT Modular UI Components (v8.0.0)
 * Reusable component builders for Sidebar items, Contacts, ChatHeader,
 * MessageBubbles, AvatarUploader, ThemeToggle, SkeletonLoader, and Toasts.
 */
(function (global) {
    'use strict';

    function esc(s) {
        return String(s ?? '')
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    const AvatarUploader = {
        resolveAvatarSrc(userObj) {
            if (!userObj) return '';
            const ver = userObj.avatar_updated_at || userObj.profile_version || '';
            if (userObj.avatar_url && typeof userObj.avatar_url === 'string') {
                const rawUrl = userObj.avatar_url.trim();
                if (!rawUrl) return '';
                if (!ver || rawUrl.includes('?v=')) return rawUrl;
                return `${rawUrl}${rawUrl.includes('?') ? '&' : '?'}v=${encodeURIComponent(String(ver))}`;
            }
            if (userObj.avatar_data && typeof userObj.avatar_data === 'string' && userObj.avatar_data.trim()) {
                if (userObj.id) {
                    return `/api/users/${Number(userObj.id)}/avatar${ver ? `?v=${encodeURIComponent(String(ver))}` : ''}`;
                }
                return userObj.avatar_data.trim();
            }
            return '';
        },
        getCustomAvatar() {
            const cu = global.currentUser;
            if (!cu || !cu.id) return '';
            return AvatarUploader.resolveAvatarSrc(cu);
        },
        gradientForName(name) {
            const palettes = [
                'linear-gradient(135deg, #2563EB, #38BDF8)',
                'linear-gradient(135deg, #4F46E5, #06B6D4)',
                'linear-gradient(135deg, #059669, #10B981)',
                'linear-gradient(135deg, #7C3AED, #EC4899)',
                'linear-gradient(135deg, #0284C7, #6366F1)',
            ];
            const str = String(name || 'q');
            let sum = 0;
            for (let i = 0; i < str.length; i++) sum += str.charCodeAt(i);
            return palettes[sum % palettes.length];
        },
        applyAvatar(el, { imageUrl = '', name = 'U', sizePx = null } = {}) {
            if (!el) return;
            const initial = (String(name || 'U').trim()[0] || 'U').toUpperCase();
            const existingImg = el.querySelector('img.avatar-img-fit');
            if (imageUrl) {
                if (existingImg) {
                    existingImg.src = imageUrl;
                } else {
                    const img = document.createElement('img');
                    img.className = 'avatar-img-fit';
                    img.alt = `${name} avatar`;
                    img.src = imageUrl;
                    img.style.cssText = 'position:absolute;inset:0;width:100%;height:100%;object-fit:cover;border-radius:50%;z-index:1;';
                    el.prepend(img);
                }
                el.style.background = 'transparent';
            } else {
                if (existingImg) existingImg.remove();
                el.style.background = AvatarUploader.gradientForName(name);
                // Set or preserve initial text node cleanly
                const txt = el.querySelector('.avatar-initial-char');
                if (txt) {
                    txt.textContent = initial;
                } else if (!el.children.length) {
                    el.textContent = initial;
                }
            }
            if (sizePx) {
                el.style.width = `${sizePx}px`;
                el.style.height = `${sizePx}px`;
            }
        }
    };

    function ContactItem(user, { isActive = false, isPinned = false, isLocked = false, isBlocked = false, isArchived = false, unreadCount = 0 } = {}) {
        const li = document.createElement('li');
        li.className = 'user-item quant-contact-item' + (isActive ? ' active' : '') + (unreadCount > 0 ? ' has-unread' : '');
        li.dataset.userId = user.id;

        const displayName = user.display_name || user.username;
        const initial = (displayName || '?')[0].toUpperCase();
        const isOnline = Boolean(user.is_online);
        const statusLabel = isArchived ? 'Archived' : (isBlocked ? 'Blocked' : (isLocked ? 'PIN Locked' : (isOnline ? 'Online' : 'Offline')));

        let badges = '';
        if (isPinned) badges += '<i data-lucide="pin" style="width:12px;height:12px;color:var(--accent-cyan);" title="Pinned"></i>';
        if (isLocked) badges += '<i data-lucide="lock" style="width:12px;height:12px;color:var(--status-warning);" title="PIN Locked"></i>';

        const peerAvatar = AvatarUploader.resolveAvatarSrc(user);

        li.innerHTML = `
            <div class="user-avatar" style="width:40px;height:40px;position:relative;background:${AvatarUploader.gradientForName(user.username)};">
                ${peerAvatar ? `<img src="${esc(peerAvatar)}" alt="${esc(displayName)}" class="avatar-img-fit" style="position:absolute;inset:0;width:100%;height:100%;object-fit:cover;border-radius:50%;">` : `<span class="avatar-initial-char">${esc(initial)}</span>`}
                <span class="avatar-online-indicator ${isOnline ? 'online' : 'offline'}" title="${isOnline ? 'Online' : 'Offline'}"></span>
            </div>
            <div class="user-info">
                <div class="user-row-top">
                    <div class="user-name-wrap">
                        <span class="user-name" style="font-weight:500;">${esc(displayName)}</span>
                        ${badges}
                    </div>
                    <span class="contact-status-chip ${isOnline ? 'online' : 'offline'}">${esc(statusLabel)}</span>
                </div>
                <div class="user-row-bottom">
                    <span class="user-preview-line">@${esc(user.username)}</span>
                    <span class="unread-count-pill" style="${unreadCount > 0 ? 'display:inline-flex;' : 'display:none;'}">${unreadCount || 1}</span>
                </div>
            </div>
            <div class="item-actions" style="display:flex;align-items:center;gap:4px;">
                ${isArchived ? `<button type="button" class="archived-unarchive-btn" title="Restore conversation to active list"><i data-lucide="archive-restore" style="width:12px;height:12px;"></i> Unarchive</button>` : ''}
                <button type="button" class="item-delete-btn" title="Delete conversation"><i data-lucide="trash-2" style="width:14px;height:14px;"></i></button>
            </div>
        `;
        return li;
    }

    const ChatHeader = {
        updateStatus(isOnline) {
            const dot = document.getElementById('chat-peer-radar-dot');
            const sub = document.getElementById('chat-peer-sub');
            if (dot) {
                dot.style.background = isOnline ? '#22C55E' : '#64748B';
                dot.style.boxShadow = isOnline ? '0 0 0 2px var(--bg-surface), 0 0 8px rgba(34,197,94,0.45)' : '0 0 0 2px var(--bg-surface)';
            }
            if (sub) {
                sub.style.display = 'inline-flex';
                sub.style.alignItems = 'center';
                sub.style.gap = '6px';
                sub.innerHTML = `<span style="width:7px;height:7px;border-radius:50%;background:${isOnline ? '#22C55E' : '#64748B'};display:inline-block;"></span><span>${isOnline ? 'Online' : 'Offline'}</span><span style="opacity:0.4;">•</span><span style="display:inline-flex;align-items:center;gap:3px;color:var(--status-verified);"><i data-lucide="lock" style="width:11px;height:11px;"></i> E2E Encrypted</span>`;
                if (global.lucide) global.lucide.createIcons();
            }
        }
    };

    const SkeletonLoader = {
        rows(count = 4, heightPx = 56) {
            return Array.from({ length: count }, () =>
                `<div class="skeleton-shimmer" style="height:${heightPx}px;border-radius:12px;margin-bottom:8px;"></div>`
            ).join('');
        }
    };

    const SoundFX = {
        playPing() {
            try {
                if (localStorage.getItem('pqc_notify_sound') === '0') return;
                const Ctx = global.AudioContext || global.webkitAudioContext;
                if (!Ctx) return;
                const ctx = new Ctx();
                const osc = ctx.createOscillator();
                const gain = ctx.createGain();
                osc.type = 'sine';
                osc.frequency.setValueAtTime(740, ctx.currentTime);
                osc.frequency.exponentialRampToValueAtTime(980, ctx.currentTime + 0.09);
                gain.gain.setValueAtTime(0.04, ctx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.14);
                osc.connect(gain);
                gain.connect(ctx.destination);
                osc.start();
                osc.stop(ctx.currentTime + 0.15);
            } catch (_) {}
        }
    };

    global.QuantUI = {
        AvatarUploader,
        ContactItem,
        ChatHeader,
        SkeletonLoader,
        SoundFX,
    };
})(window);
