        const _SAFE_INLINE_TAGS = new Set(['b', 'strong', 'i', 'em', 'u', 's', 'del', 'br', 'span', 'a', 'small', 'sub', 'sup', 'code']);

        function sanitizeUrl(rawUrl, allowImageData = false) {
            if (!rawUrl || typeof rawUrl !== 'string') return '#';
            const trimmed = rawUrl.trim();
            if (!trimmed) return '#';
            const lower = trimmed.toLowerCase();
            if (trimmed.startsWith('{{') && trimmed.endsWith('}}')) return trimmed;
            if (trimmed.startsWith('#')) return trimmed;
            if (trimmed.startsWith('/') && !trimmed.startsWith('//')) return trimmed;
            if (lower.startsWith('http://') || lower.startsWith('https://') || lower.startsWith('mailto:') || lower.startsWith('tel:')) {
                return trimmed;
            }
            if (allowImageData && /^data:image\/(?:png|jpe?g|gif|webp);base64,[a-z0-9+/=\s]+$/i.test(trimmed)) {
                return trimmed;
            }
            return allowImageData ? '' : '#';
        }

        function sanitizeCssValue(val, fallback = '') {
            if (val === null || val === undefined) return fallback;
            const s = String(val).replace(/[;{}<>"'`]/g, '');
            if (/(?:javascript|vbscript|expression\s*\(|url\s*\()/i.test(s)) {
                return fallback;
            }
            return s.trim() || fallback;
        }

        function escapeHtmlAttr(val) {
            return String(val || '')
                .replace(/&/g, '&amp;')
                .replace(/"/g, '&quot;')
                .replace(/'/g, '&#39;')
                .replace(/</g, '&lt;')
                .replace(/>/g, '&gt;');
        }

        function _sanitizeInlineSpanStyle(styleStr) {
            const allowed = [];
            String(styleStr || '').split(';').forEach(decl => {
                const idx = decl.indexOf(':');
                if (idx <= 0) return;
                const prop = decl.slice(0, idx).trim().toLowerCase();
                const val = sanitizeCssValue(decl.slice(idx + 1), '');
                if (!val) return;
                if (['color', 'font-weight', 'font-style', 'text-decoration'].includes(prop)) {
                    allowed.push(`${prop}:${val}`);
                }
            });
            return allowed.join(';');
        }

        function _serializeSafeDomNode(node) {
            if (!node) return '';
            if (node.nodeType === 3) {
                return escapeHtmlAttr(node.nodeValue || '');
            }
            if (node.nodeType !== 1) return '';
            const tag = (node.tagName || '').toLowerCase();
            if (['script', 'style', 'iframe', 'object', 'embed', 'svg', 'math', 'form'].includes(tag)) {
                return '';
            }
            let childrenHtml = '';
            node.childNodes.forEach(ch => {
                childrenHtml += _serializeSafeDomNode(ch);
            });
            if (!_SAFE_INLINE_TAGS.has(tag)) {
                return childrenHtml;
            }
            if (tag === 'br') return '<br>';
            let attrs = '';
            if (tag === 'a') {
                const href = sanitizeUrl(node.getAttribute('href') || '#', false);
                attrs += ` href="${escapeHtmlAttr(href)}"`;
                const tgt = node.getAttribute('target');
                if (tgt === '_blank' || tgt === '_self') {
                    attrs += ` target="${tgt}" rel="noopener noreferrer"`;
                }
            } else if (tag === 'span') {
                const st = _sanitizeInlineSpanStyle(node.getAttribute('style') || '');
                if (st) attrs += ` style="${escapeHtmlAttr(st)}"`;
            }
            return `<${tag}${attrs}>${childrenHtml}</${tag}>`;
        }

        function sanitizeBlockHtml(raw, convertNewlines = false) {
            let text = String(raw || '');
            if (convertNewlines) {
                text = text.replace(/\n/g, '<br>');
            }
            if (!text) return '';
            if (typeof DOMParser !== 'undefined') {
                const doc = new DOMParser().parseFromString(text, 'text/html');
                let out = '';
                doc.body.childNodes.forEach(ch => {
                    out += _serializeSafeDomNode(ch);
                });
                return out;
            }
            return escapeHtmlAttr(text);
        }

        function _sanitizePreviewCssText(cssText) {
            return String(cssText || '')
                .replace(/@import\b[^;\n]*(?:;|$)/gi, '')
                .replace(/expression\s*\(/gi, 'invalid-expr(')
                .replace(/(?:java|vb)script\s*:/gi, 'invalid-proto:')
                .replace(/\b(?:behavior|-moz-binding)\s*:/gi, 'invalid-prop:');
        }

        // Blocks script-capable URL schemes; data: URLs are only kept for raster images.
        function _isUnsafePreviewUrl(normalizedUrl) {
            if (normalizedUrl.startsWith('javascript:') || normalizedUrl.startsWith('vbscript:')) return true;
            if (normalizedUrl.startsWith('data:')) return !/^data:image\/(?:png|gif|jpe?g|webp|avif|bmp);/.test(normalizedUrl);
            return false;
        }

        function sanitizeFullHtmlForPreview(rawHtml) {
            const s = String(rawHtml || '');
            if (!s) return '';
            if (typeof DOMParser !== 'undefined') {
                const doc = new DOMParser().parseFromString(s, 'text/html');
                doc.querySelectorAll('script, iframe, object, embed, applet, base, form, link[rel="import" i], meta[http-equiv="refresh" i]').forEach(el => el.remove());
                doc.querySelectorAll('style').forEach(styleEl => {
                    styleEl.textContent = _sanitizePreviewCssText(styleEl.textContent || '');
                });
                const urlAttrs = new Set(['href', 'src', 'action', 'xlink:href', 'poster']);
                doc.querySelectorAll('*').forEach(el => {
                    Array.from(el.attributes).forEach(attr => {
                        const name = attr.name.toLowerCase();
                        if (name.startsWith('on') || name === 'srcdoc' || name === 'formaction') {
                            el.removeAttribute(attr.name);
                            return;
                        }
                        if (urlAttrs.has(name)) {
                            const norm = attr.value.replace(/[\s\u0000-\u001f]+/g, '').toLowerCase();
                            if (_isUnsafePreviewUrl(norm)) {
                                el.removeAttribute(attr.name);
                            }
                        } else if (name === 'style') {
                            el.setAttribute('style', _sanitizePreviewCssText(attr.value));
                        }
                    });
                });
                return '<!DOCTYPE html>' + doc.documentElement.outerHTML;
            }
            // Every browser this UI supports has DOMParser. Fail closed rather than
            // fall back to regex-based HTML sanitizing, which can't be made complete.
            return '';
        }

        function compileBlocksToHtml(blocks, customFooterHtml = null, isFooterMode = false) {
            function compileSingleBlock(b) {
                if (!b) return '';
                if (b.type === 'paragraph') {
                    const align = sanitizeCssValue(b.align, 'left');
                    const padding = sanitizeCssValue(b.padding, '10px 0');
                    const size = sanitizeCssValue(b.size, '16px');
                    const color = sanitizeCssValue(b.color, '#374151');
                    return `
                    <tr>
                        <td align="${escapeHtmlAttr(align)}" style="padding: ${padding};">
                            <p style="margin: 0; font-family: sans-serif; font-size: ${size}; color: ${color}; line-height: 1.6; text-align: ${align};">
                                ${sanitizeBlockHtml(b.text || '', true)}
                            </p>
                        </td>
                    </tr>`;
                } else if (b.type === 'heading') {
                    const align = sanitizeCssValue(b.align, 'center');
                    const padding = sanitizeCssValue(b.padding, '10px 0');
                    const size = sanitizeCssValue(b.size, '28px');
                    const color = sanitizeCssValue(b.color, '#111827');
                    return `
                    <tr>
                        <td align="${escapeHtmlAttr(align)}" style="padding: ${padding};">
                            <h1 style="margin: 0; font-family: sans-serif; font-size: ${size}; color: ${color}; font-weight: bold; line-height: 1.3; text-align: ${align};">
                                ${sanitizeBlockHtml(b.text || '', false)}
                            </h1>
                        </td>
                    </tr>`;
                } else if (b.type === 'button') {
                    const align = sanitizeCssValue(b.align, 'center');
                    const bgColor = sanitizeCssValue(b.bg_color, '#4f46e5');
                    const borderRadius = sanitizeCssValue(b.border_radius, '6px');
                    const padding = sanitizeCssValue(b.padding, '12px 24px');
                    const textColor = sanitizeCssValue(b.text_color, '#ffffff');
                    const href = sanitizeUrl(b.url || '#', false);
                    return `
                    <tr>
                        <td align="${escapeHtmlAttr(align)}" style="padding: 15px 0;">
                            <table border="0" cellpadding="0" cellspacing="0" style="margin: 0 auto; border-collapse: separate;">
                                <tr>
                                    <td align="center" bgcolor="${escapeHtmlAttr(bgColor)}" style="border-radius: ${borderRadius};">
                                        <a href="${escapeHtmlAttr(href)}" target="_blank" style="display: inline-block; padding: ${padding}; font-family: sans-serif; font-size: 15px; font-weight: bold; color: ${textColor}; text-decoration: none; border-radius: ${borderRadius};">
                                            ${escapeHtmlAttr(b.text || '')}
                                        </a>
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>`;
                } else if (b.type === 'image') {
                    const borderRadius = sanitizeCssValue(b.border_radius, '0px');
                    const padding = sanitizeCssValue(b.padding, '10px 0');
                    const imgSrc = sanitizeUrl(b.url || 'https://picsum.photos/600/300', true) || 'https://picsum.photos/600/300';
                    const imgStyle = `display: block; width: 100%; max-width: 600px; height: auto; border: 0; border-radius: ${borderRadius};`;
                    const imgHtml = `<img src="${escapeHtmlAttr(imgSrc)}" alt="${escapeHtmlAttr(b.alt || 'Image')}" style="${imgStyle}" />`;
                    const linkHref = (b.link_url && b.link_url.trim()) ? sanitizeUrl(b.link_url.trim(), false) : '';
                    const content = (linkHref && linkHref !== '#') ? `<a href="${escapeHtmlAttr(linkHref)}" target="_blank" style="display: block; text-decoration: none;">${imgHtml}</a>` : imgHtml;
                    return `
                    <tr>
                        <td align="center" style="padding: ${padding};">
                            ${content}
                        </td>
                    </tr>`;
                } else if (b.type === 'divider') {
                    const padding = sanitizeCssValue(b.padding, '20px 0');
                    const height = sanitizeCssValue(b.height, '1px');
                    const color = sanitizeCssValue(b.color, '#e5e7eb');
                    return `
                    <tr>
                        <td style="padding: ${padding};">
                            <table border="0" cellpadding="0" cellspacing="0" width="100%">
                                <tr>
                                    <td height="${escapeHtmlAttr(height)}" bgcolor="${escapeHtmlAttr(color)}" style="font-size: 1px; line-height: 1px;">&nbsp;</td>
                                </tr>
                            </table>
                        </td>
                    </tr>`;
                } else if (b.type === 'spacer') {
                    const height = sanitizeCssValue(b.height, '20px');
                    return `
                    <tr>
                        <td height="${escapeHtmlAttr(height)}" style="font-size: 1px; line-height: 1px;">&nbsp;</td>
                    </tr>`;
                }
                return '';
            }

            let rowsHtml = '';
            for (let block of blocks) {
                if (block.type === 'heading') {
                    rowsHtml += compileSingleBlock(block);
                } else if (block.type === 'paragraph') {
                    rowsHtml += compileSingleBlock(block);
                } else if (block.type === 'button') {
                    rowsHtml += compileSingleBlock(block);
                } else if (block.type === 'image') {
                    rowsHtml += compileSingleBlock(block);
                } else if (block.type === 'columns') {
                    let leftPct = '48%';
                    let rightPct = '48%';
                    let gapPct = '4%';
                    if (block.layout === '70-30') {
                        leftPct = '68%';
                        rightPct = '28%';
                        gapPct = '4%';
                    } else if (block.layout === '30-70') {
                        leftPct = '28%';
                        rightPct = '68%';
                        gapPct = '4%';
                    }
                    
                    let leftHtml = '';
                    if (block.left.type === 'paragraph') {
                        leftHtml = `<div style="text-align: ${sanitizeCssValue(block.left.align, 'left')}; color: ${sanitizeCssValue(block.left.color, '#334155')}; font-family: sans-serif; font-size: ${sanitizeCssValue(block.left.size, '15px')}; line-height: 1.5;">${sanitizeBlockHtml(block.left.text || '', true)}</div>`;
                    } else if (block.left.type === 'heading') {
                        leftHtml = `<h3 style="text-align: ${sanitizeCssValue(block.left.align, 'center')}; color: ${sanitizeCssValue(block.left.color, '#1e293b')}; font-family: sans-serif; font-size: ${sanitizeCssValue(block.left.size, '22px')}; margin: 0 0 10px 0;">${sanitizeBlockHtml(block.left.text || '', false)}</h3>`;
                    } else if (block.left.type === 'image') {
                        const imgStyle = `display: block; width: 100%; height: auto; border: 0; border-radius: ${sanitizeCssValue(block.left.border_radius, '4px')};`;
                        const imgSrc = sanitizeUrl(block.left.url || 'https://picsum.photos/300/150', true) || 'https://picsum.photos/300/150';
                        const imgHtml = `<img src="${escapeHtmlAttr(imgSrc)}" alt="${escapeHtmlAttr(block.left.alt || '')}" style="${imgStyle}" />`;
                        const linkHref = (block.left.link_url && block.left.link_url.trim()) ? sanitizeUrl(block.left.link_url.trim(), false) : '';
                        leftHtml = (linkHref && linkHref !== '#') ? `<a href="${escapeHtmlAttr(linkHref)}" target="_blank" style="display: block; text-decoration: none;">${imgHtml}</a>` : imgHtml;
                    } else if (block.left.type === 'button') {
                        leftHtml = `
                        <table border="0" cellpadding="0" cellspacing="0" align="${escapeHtmlAttr(sanitizeCssValue(block.left.align, 'center'))}">
                            <tr>
                                <td align="center" bgcolor="${escapeHtmlAttr(sanitizeCssValue(block.left.bg_color, '#4f46e5'))}" style="border-radius: 4px;">
                                    <a href="${escapeHtmlAttr(sanitizeUrl(block.left.url || '#', false))}" target="_blank" style="display: inline-block; padding: 8px 16px; font-family: sans-serif; font-size: 13px; font-weight: bold; color: ${sanitizeCssValue(block.left.text_color, '#ffffff')}; text-decoration: none; border-radius: 4px;">
                                        ${escapeHtmlAttr(block.left.text || '')}
                                    </a>
                                </td>
                            </tr>
                        </table>`;
                    }
                    
                    let rightHtml = '';
                    if (block.right.type === 'paragraph') {
                        rightHtml = `<div style="text-align: ${sanitizeCssValue(block.right.align, 'left')}; color: ${sanitizeCssValue(block.right.color, '#334155')}; font-family: sans-serif; font-size: ${sanitizeCssValue(block.right.size, '15px')}; line-height: 1.5;">${sanitizeBlockHtml(block.right.text || '', true)}</div>`;
                    } else if (block.right.type === 'heading') {
                        rightHtml = `<h3 style="text-align: ${sanitizeCssValue(block.right.align, 'center')}; color: ${sanitizeCssValue(block.right.color, '#1e293b')}; font-family: sans-serif; font-size: ${sanitizeCssValue(block.right.size, '22px')}; margin: 0 0 10px 0;">${sanitizeBlockHtml(block.right.text || '', false)}</h3>`;
                    } else if (block.right.type === 'image') {
                        const imgStyle = `display: block; width: 100%; height: auto; border: 0; border-radius: ${sanitizeCssValue(block.right.border_radius, '4px')};`;
                        const imgSrc = sanitizeUrl(block.right.url || 'https://picsum.photos/300/150', true) || 'https://picsum.photos/300/150';
                        const imgHtml = `<img src="${escapeHtmlAttr(imgSrc)}" alt="${escapeHtmlAttr(block.right.alt || '')}" style="${imgStyle}" />`;
                        const linkHref = (block.right.link_url && block.right.link_url.trim()) ? sanitizeUrl(block.right.link_url.trim(), false) : '';
                        rightHtml = (linkHref && linkHref !== '#') ? `<a href="${escapeHtmlAttr(linkHref)}" target="_blank" style="display: block; text-decoration: none;">${imgHtml}</a>` : imgHtml;
                    } else if (block.right.type === 'button') {
                        rightHtml = `
                        <table border="0" cellpadding="0" cellspacing="0" align="${escapeHtmlAttr(sanitizeCssValue(block.right.align, 'center'))}">
                            <tr>
                                <td align="center" bgcolor="${escapeHtmlAttr(sanitizeCssValue(block.right.bg_color, '#4f46e5'))}" style="border-radius: 4px;">
                                    <a href="${escapeHtmlAttr(sanitizeUrl(block.right.url || '#', false))}" target="_blank" style="display: inline-block; padding: 8px 16px; font-family: sans-serif; font-size: 13px; font-weight: bold; color: ${sanitizeCssValue(block.right.text_color, '#ffffff')}; text-decoration: none; border-radius: 4px;">
                                        ${escapeHtmlAttr(block.right.text || '')}
                                    </a>
                                </td>
                            </tr>
                        </table>`;
                    }
                    
                    rowsHtml += `
                    <tr>
                        <td style="padding: 15px 0;">
                            <table border="0" cellpadding="0" cellspacing="0" width="100%">
                                <tr>
                                    <td width="${leftPct}" valign="${block.left.valign || 'top'}">
                                        ${leftHtml}
                                    </td>
                                    <td width="${gapPct}">&nbsp;</td>
                                    <td width="${rightPct}" valign="${block.right.valign || 'top'}">
                                        ${rightHtml}
                                    </td>
                                </tr>
                            </table>
                        </td>
                    </tr>`;
                } else if (block.type === 'divider') {
                    rowsHtml += compileSingleBlock(block);
                } else if (block.type === 'spacer') {
                    rowsHtml += compileSingleBlock(block);
                } else if (block.type === 'conditional') {
                    const innerHtml = compileSingleBlock(block.innerBlock || { type: 'paragraph', text: block.text || 'Conditional text...', color: block.color, align: block.align, size: block.size, padding: block.padding });
                    const previewVisible = block.preview_visible !== false ? 'true' : 'false';
                    rowsHtml += `
                    <!-- start_conditional condition="${block.condition || ''}" preview_visible="${previewVisible}" -->
                    {% if ${block.condition || 'true'} %}
                    ${innerHtml}
                    {% endif %}
                    <!-- end_conditional -->`;
                }
            }
            
            if (isFooterMode) {
                return rowsHtml;
            }
            
            let footerSegment = `
                                 <tr>
                                     <td style="padding-top: 40px;">
                                         <table border="0" cellpadding="0" cellspacing="0" width="100%">
                                             <tr>
                                                 <td height="1" bgcolor="#e5e7eb" style="font-size:1px; line-height:1px;">&nbsp;</td>
                                             </tr>
                                             <tr>
                                                 <td align="center" style="padding-top: 20px; font-family: sans-serif; font-size: 12px; color: #9ca3af; line-height: 1.5;">
                                                     You are receiving this email because you subscribed to our newsletter list.<br>
                                                     <a href="{{unsubscribe_url}}" style="color: #6366f1; text-decoration: underline;">Unsubscribe</a> from this list.
                                                 </td>
                                             </tr>
                                         </table>
                                     </td>
                                 </tr>`;
                                 
            if (customFooterHtml) {
                footerSegment = `
                                 <tr>
                                     <td style="padding-top: 40px;">
                                         <table border="0" cellpadding="0" cellspacing="0" width="100%">
                                             <tr>
                                                 <td height="1" bgcolor="#e5e7eb" style="font-size:1px; line-height:1px;">&nbsp;</td>
                                             </tr>
                                             ${customFooterHtml}
                                         </table>
                                     </td>
                                 </tr>`;
            }
            
            return `<!DOCTYPE html>
            <html>
            <head>
                <meta charset="utf-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>Newsletter</title>
                <style>
                    body { margin: 0; padding: 0; background-color: #f3f4f6; -webkit-font-smoothing: antialiased; }
                    img { max-width: 100%; height: auto; display: block; border: 0; }
                </style>
            </head>
            <body style="margin: 0; padding: 0; background-color: #f3f4f6; font-family: sans-serif;">
                <table border="0" cellpadding="0" cellspacing="0" width="100%" bgcolor="#f3f4f6" style="table-layout: fixed;">
                    <tr>
                        <td align="center" style="padding: 40px 10px;">
                            <!--[if mso]>
                            <table align="center" border="0" cellspacing="0" cellpadding="0" width="600">
                            <tr>
                            <td align="center" valign="top" width="600">
                            <![endif]-->
                            <table border="0" cellpadding="0" cellspacing="0" width="100%" style="max-width: 600px; background-color: #ffffff; border-radius: 12px; overflow: hidden; box-shadow: 0 4px 12px rgba(0,0,0,0.08); padding: 40px;">
                                ${rowsHtml}
                                ${footerSegment}
                            </table>
                            <!--[if mso]>
                            </td>
                            </tr>
                            </table>
                            <![endif]-->
                        </td>
                    </tr>
                </table>
            </body>
            </html>`;
        }

        function polyPressApp() {
            return {
                authenticated: false,
                activeTab: 'dashboard',
                
                confirmModal: {
                    open: false,
                    title: '',
                    message: '',
                    isPrompt: false,
                    isDanger: false,
                    inputValue: '',
                    inputPlaceholder: '',
                    cancelText: 'Cancel',
                    confirmText: 'Confirm',
                    resolve: null
                },
                token: null,
                draggedIndex: null,
                toasts: [],
                dashboardChart: null,
                
                // Onboarding & 2FA controls
                setupCompleted: true,
                setupForm: {
                    app_name: 'PolyPress',
                    tenant_name: '',
                    public_url: '',
                    trusted_proxy_ips: '127.0.0.1,::1',
                    admin_name: 'System Administrator',
                    admin_email: '',
                    admin_password: '',
                    direct_send: false,
                    mta_from_prefix: 'noreply',
                    dkim_domain: '',
                    dkim_selector: 'polypress',
                    smtp_host: '',
                    smtp_port: 587,
                    smtp_username: '',
                    smtp_password: '',
                    smtp_use_ssl: false,
                    smtp_use_tls: true,
                    imap_host: '',
                    imap_port: 993,
                    imap_username: '',
                    imap_password: '',
                    imap_use_ssl: true
                },
                totpRequired: false,
                totpForm: { email: '', code: '', challenge_token: '' },
                totpSetup: { secret: '', uri: '', code: '', current_password: '', step: 1 },
                dnsTestResults: {
                    mx: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                    spf: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] }, spf_warning: '' },
                    dkim: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                    dmarc: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                    ptr: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                    blacklist: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } }
                },
                dnsTesting: false,
                detectedPublicIp: '',
                outboxQueue: [],
                mockPreviewFields: { name: 'John Doe', email: 'john@example.com' },
                previewIframeSrc: '',

                // Form payloads
                loginForm: { email: '', password: '' },
                loginError: '',
                loggingIn: false,
                campaignForm: { name: '', subject: '', description: '', list_id: '', list_ids: [] },
                listForm: { name: '', description: '' },
                tenantForm: { id: null, name: '', generate_dkim: true },
                subscriberForm: { id: null, email: '', name: '', status: 'active', tags: '', custom_data: {} },
                launchScheduling: { enabled: false, date: '', timezone: 'UTC' },
                embedCodeTheme: 'dark',
                embedTab: 'widget',
                embedPreviewHeight: 310,
                embedOptions: {
                    width: '100%',
                    height: 'auto',
                    auto_resize: true,
                    accent: '#2563eb',
                    align: 'center',
                    card: true,
                    compact: false,
                    show_title: true,
                    title: '',
                    button_text: 'Subscribe',
                },
                
                // Host admin & user management state
                hostAdminMode: true,
                activeTenantId: localStorage.getItem('polypress_active_tenant') || null,
                usersList: [],
                userForm: { id: null, email: '', name: '', password: '', role: 'tenant_user', tenant_id: null, allowed_tenants: [], auth_type: 'local', is_active: true },
                userModalOpen: false,
                profileModalOpen: false,
                profileForm: { name: '', current_password: '', password: '' },
                
                // Session details
                loadingSession: true,
                mobileSidebarOpen: false,
                user: { id: null, email: '', name: '', role: '', tenant_id: null, totp_enabled: false },
                tenant: { id: null, name: '', direct_send: false, direct_send_opportunistic_tls: true, mta_from_prefix: 'noreply', speed_emails_per_hour: 500, queue_send_order: 'default', bounce_provider: 'imap', bounce_webhook_token: '', verp_enabled: true, subscription_confirmed_html: '', unsubscribed_html: '' },
                globalSettings: { app_name: '', app_logo: null, public_url: '', trusted_proxy_ips: '127.0.0.1,::1', trusted_proxy_env_locked: false, oidc_enabled: false, local_login_enabled: true, oidc_require_email_verified: false, auto_update: false, update_channel: 'stable', backup_token: '', external_backup_url: '', external_backup_auth_header: '', sending_ip_override: '', disable_ipv6: false, disable_ipv6_env_locked: false, oidc_role_claim: 'role', oidc_tenant_claim: 'tenant', oidc_super_admin_value: 'super_admin', oidc_tenant_admin_value: 'tenant_admin', oidc_tenant_user_value: 'tenant_user', backup_interval_hours: 0, backup_retention_count: 10, max_global_sending_threads: 50, max_domain_sending_threads: 20, smtp_connection_reuse: true },
                proxyCheckState: { testing: false, result: null, error: '' },
                updateStatus: { current_commit: '', current_tag: '', latest_commit: '', latest_tag: '', update_available: false, update_channel: 'stable', auto_update: false, is_systemd: false, is_docker: false },
                schemaMismatch: { active: false, code_ver: 0, db_ver: 0 },
                schemaBypassForm: { email: '', password: '', totp_code: '' },
                schemaBypassing: false,
                updateChecking: false,
                updateInstalling: false,
                smtpTestEmail: '',
                testingSmtp: false,
                testingImap: false,
                isEditingOptIn: false,
                isEditingFooter: false,
                optInSubject: 'Confirm Your Subscription',
                loadingDashboardStats: false,
                sslForm: { domain: '', email: '', use_staging: true },
                sslStatus: { configured: false, expiry: '', issuer: '', subject: '' },
                acmeLogs: [],
                sslGenerating: false,
                apiKeys: [],
                webhooks: [],
                webhookDeliveries: [],
                suppressions: [],
                suppressionsTotal: 0,
                suppressionSearch: '',
                suppressionReasonFilter: '',
                newSuppression: { email: '', reason: 'manual', details: '' },
                lintResult: null,
                lintLoading: false,
                newlyCreatedKey: '',
                webhookForm: { url: '', events_str: '*' },
                confirmResetHistory: false,
                confirmResetAll: false,
                
                // Content lists
                campaigns: [],
                lists: [],
                tenants: [],
                backups: [],
                systemStats: { db_size: 0, history_db_size: 0, assets_size: 0, assets_count: 0, tenant_stats: [] },
                deliveryDiagnostics: { active_threads: 0, max_sending_threads: 10, speed_limit_per_hour: 0, pending: 0, sending: 0, sent: 0, failed: 0, deferred: 0, sent_last_hour: 0, sent_last_24h: 0, recent_failures: [] },
                retryingFailedLogs: false,
                diagnosticsIntervalId: null,
                automationsList: [],
                activeFlowTarget: { name: '', description: '', flow_data: { trigger: { list_id: '' }, nodes: [] } },
                automationForm: { name: '', description: '', list_id: '' },
                selectedAutomationNodeId: null,
                activeAutomationLogs: [],
                activeEditorVariantId: 'A',
                previewVariantId: 'A',
                
                // Modals
                modals: {
                    createCampaign: false,
                    createList: false,
                    editFields: false,
                    embedCode: false,
                    addSubscriber: false,
                    createTenant: false,
                    csvImport: false,
                    confirmLaunch: false,
                    stats: false,
                    campaignPreview: false,
                    createWebhook: false,
                    targetPreview: false,
                    dnsDetails: false,
                    insertLink: false,
                    sendTest: false,
                    listHygiene: false,
                    statusExplainer: false,
                    loopbackTest: false,
                    createAutomation: false,
                    automationLogs: false,
                    manageABVariants: false,
                    subscriberActivity: false,
                    purgeQueue: false,
                    campaignLint: false
                },
                sanitizeBlockHtml(raw, convertNewlines = false) {
                    return sanitizeBlockHtml(raw, convertNewlines);
                },
                sanitizeUrl(url, allowImageData = false) {
                    return sanitizeUrl(url, allowImageData);
                },
                sanitizeCssValue(val, fallback = '') {
                    return sanitizeCssValue(val, fallback);
                },
                purgeOptionMarkFailed: false,
                selectedSubscriberEmail: '',
                testSendEmail: '',
                hygieneChecking: false,
                hygieneResults: null,
                subscriberActivities: [],
                linkForm: { text: '', url: 'https://' },
                lastFocusedInput: { id: '', selectionStart: 0, selectionEnd: 0 },
                explainingStatus: '',
                loopbackTestSteps: [],
                dnsDetailRecord: null,
                targetPreviewData: [],
                targetPreviewTotal: 0,
                targetPreviewPage: 1,
                targetPreviewFilter: { search: '', status: '' },
                
                // Bulk Selection State
                subscribersSelected: [],
                subscribersSelectAllState: 'none', // 'none', 'page', 'all'
                campaignsSelected: [],
                campaignsSelectAllState: 'none', // 'none', 'page', 'all'
                
                // Subscriber sub list bindings
                listSelected: null,
                listSelectedName: '',
                listSelectedFields: [],
                subscribers: [],
                subscribersCount: 0,
                subscribersPage: 1,
                subscribersSearch: '',
                subscribersFilterStatus: '',
                subscribersFilterEngagement: '',
                subscribersFilterTag: '',

                // Custom fields mapping
                fieldsListTarget: { name: '', custom_fields: [], form_settings: { name_required: false } },
                newField: { label: '', key: '' },
                
                // Embed code helpers
                embedCodeTag: 'Website',
                embedCodeString: '',
                embedIframeSrc: '',
                
                // Password recovery state
                showForgotPasswordView: false,
                forgotPasswordEmail: '',
                showResetPasswordView: false,
                resetPasswordToken: '',
                resetPasswordForm: { password: '', confirmPassword: '' },

                // CSV upload state
                csvListTarget: { name: '', custom_fields: [] },
                csvFile: null,
                csvHeaders: [],
                csvDelimiter: ',',
                csvMapping: { email: '', name: '', status: '', status_mappings: { active: '', unsubscribed: '', pending: '', bounced: '', spam: '' }, custom_fields: {} },
                csvImportStep: 1,
                
                // Visual block editor state
                editingCampaign: { id: null, name: '', subject: '', send_order: 'inherit', target_rules: { tag: '', engagement: [], signup_after: '', signup_before: '', last_opened_days_under: '', last_opened_days_over: '', opens_count_over: '', opens_count_under: '', location_country: '' } },
                targetingCollapsed: true,
                editorBlocks: [],
                selectedBlockIndex: null,
                
                // Stats popup
                campaignStats: { name: '', sent: 0, opens: 0, clicks: 0, unique_clicks: 0, bounces: 0, click_stats: [] },
                showClickMapVisualizer: false,
                clickMapHtml: '',
                clickMapStats: [],
                
                // Dashboard summary
                stats: { totalSubscribers: 0, campaignsSent: 0, avgOpenRate: 0, avgBounceRate: 0 },
                
                // Pre-fetched sub-templates
                templates: {},
                
                // Custom logo versioning
                logoVersion: Date.now(),
                logoFileName: '',
                
                // Debounce timers & chart timeout identifiers
                _iconTimerId: null,
                _dashboardInFlight: null,
                chartTimeoutId: null,
                
                // Historical Reports state
                reportsData: [],
                reportsFilterStartDate: '',
                reportsFilterEndDate: '',
                reportsSettings: { retention_days: 30, frequency_hours: 24 },
                reportsChart: null,
                reportsChartTimeoutId: null,
                reportsTimezone: 'local',
                dashboardPeriod: 30,
                trends: {
                    subscribers: { diff: 0 },
                    campaigns: { diff: 0 },
                    openRate: { diff: 0 },
                    bounceRate: { diff: 0 }
                },

                askConfirm(message, title = 'Confirm Action', isDanger = false) {
                    return new Promise((resolve) => {
                        this.confirmModal.title = title;
                        this.confirmModal.message = message;
                        this.confirmModal.isPrompt = false;
                        this.confirmModal.isDanger = isDanger;
                        this.confirmModal.cancelText = 'Cancel';
                        this.confirmModal.confirmText = 'Confirm';
                        this.confirmModal.resolve = resolve;
                        this.confirmModal.open = true;
                    });
                },
                
                askPrompt(message, placeholder = '', title = 'Enter Value') {
                    return new Promise((resolve) => {
                        this.confirmModal.title = title;
                        this.confirmModal.message = message;
                        this.confirmModal.isPrompt = true;
                        this.confirmModal.inputValue = '';
                        this.confirmModal.inputPlaceholder = placeholder;
                        this.confirmModal.isDanger = false;
                        this.confirmModal.cancelText = 'Cancel';
                        this.confirmModal.confirmText = 'Submit';
                        this.confirmModal.resolve = resolve;
                        this.confirmModal.open = true;
                    });
                },

                refreshIcons() {
                    if (this._iconTimerId) {
                        clearTimeout(this._iconTimerId);
                    }
                    this._iconTimerId = setTimeout(() => {
                        this._iconTimerId = null;
                        if (window.lucide) {
                            if (typeof window.lucide.createIcons === 'function') {
                                window.lucide.createIcons();
                            } else if (typeof window.lucide.replace === 'function') {
                                window.lucide.replace();
                            }
                        }
                    }, 60);
                },

                async initApp() {
                    this.loadingSession = true;
                    if (!window._polypressEmbedListenerAdded) {
                        window._polypressEmbedListenerAdded = true;
                        window.addEventListener('message', (event) => {
                            if (event.origin !== window.location.origin) return;
                            if (event.data && event.data.type === 'polypress-embed-resize' && event.data.height) {
                                this.embedPreviewHeight = Math.max(120, Number(event.data.height) + 4);
                            }
                        });
                    }
                    try {
                        // Pre-fetch sub-templates in parallel using cache-busted app version
                        const templates = ['dashboard', 'campaigns', 'subscribers', 'settings', 'users', 'reports', 'admin', 'automations'];
                        const assetVer = encodeURIComponent(window.POLYPRESS_VERSION || '1');
                        this.templates = {};
                        await Promise.all(templates.map(async (t) => {
                            try {
                                const res = await fetch(`/static/templates/${t}.html?v=${assetVer}`);
                                if (res.ok) {
                                    this.templates[t] = await res.text();
                                }
                            } catch (e) {
                                console.error(`Failed to pre-fetch template ${t}:`, e);
                            }
                        }));

                        // Check schema status first
                        try {
                            const statusRes = await fetch('/api/admin/update/schema-status');
                            if (statusRes.ok) {
                                const statusData = await statusRes.json();
                                if (statusData.schema_mismatch) {
                                    this.schemaMismatch.active = true;
                                    this.schemaMismatch.code_ver = statusData.current_code_version;
                                    this.schemaMismatch.db_ver = statusData.db_schema_version;
                                    this.refreshIcons();
                                    return;
                                }
                            }
                        } catch(e) {
                            console.error('Error fetching schema status:', e);
                        }

                        // Check if setup completed
                        try {
                            const statusRes = await fetch('/api/auth/setup/status');
                            const statusData = await statusRes.json();
                            this.setupCompleted = statusData.setup_completed;
                        } catch(e) {
                            this.setupCompleted = true;
                        }

                        // Check for reset-password hash on startup
                        if (window.location.hash.startsWith('#/reset-password')) {
                            const hashParts = window.location.hash.split('?');
                            if (hashParts.length > 1) {
                                const hashParams = new URLSearchParams(hashParts[1]);
                                this.resetPasswordToken = hashParams.get('token');
                                if (this.resetPasswordToken) {
                                    this.showResetPasswordView = true;
                                }
                            }
                        }
                        window.addEventListener('hashchange', () => {
                            if (window.location.hash.startsWith('#/reset-password')) {
                                const hashParts = window.location.hash.split('?');
                                if (hashParts.length > 1) {
                                    const hashParams = new URLSearchParams(hashParts[1]);
                                    this.resetPasswordToken = hashParams.get('token');
                                    if (this.resetPasswordToken) {
                                        this.showResetPasswordView = true;
                                    }
                                }
                            }
                        });

                        localStorage.removeItem('polypress_token');
                        this.token = null;
                        await this.loadGlobalConfig();
                        
                        const urlParams = new URLSearchParams(window.location.search);
                        // Check for OIDC error in URL query params or hash query params
                        let urlError = urlParams.get('error');
                        if (!urlError && window.location.hash.includes('?')) {
                            const hashParams = new URLSearchParams(window.location.hash.split('?')[1]);
                            urlError = hashParams.get('error');
                        }
                        if (urlError) {
                            const decodedErr = decodeURIComponent(urlError);
                            const errMap = {
                                email_not_verified: 'OIDC login failed: your identity provider marked your email as unverified.',
                                invalid_oidc_state: 'OIDC login failed: invalid or expired login state. Please try again.',
                                no_email_claim: 'OIDC login failed: your identity provider did not return an email claim.',
                                OIDC_disabled: 'OIDC login is disabled by the administrator.',
                                oidc_authentication_failed: 'OIDC authentication failed. Check the PolyPress server logs for details.',
                                account_disabled: 'OIDC login failed: your account has been deactivated by an administrator.',
                                missing_oidc_code: 'OIDC login failed: authorization code was not returned by the identity provider.',
                                domain_not_allowed: 'OIDC login failed: your email domain is not in the allowed OIDC domains whitelist.',
                                local_account_only: 'OIDC login failed: this email is configured for local password authentication only.',
                            };
                            const displayErr = errMap[decodedErr] || decodedErr;
                            this.loginError = displayErr;
                            this.showToast(displayErr, 'error');
                            // Clean url
                            let cleanUrl = window.location.pathname;
                            if (window.location.hash) {
                                const hashParts = window.location.hash.split('?');
                                if (hashParts.length > 1) {
                                    const hashParams = new URLSearchParams(hashParts[1]);
                                    hashParams.delete('error');
                                    const remaining = hashParams.toString();
                                    cleanUrl += hashParts[0] + (remaining ? '?' + remaining : '');
                                } else {
                                    cleanUrl += window.location.hash;
                                }
                            } else {
                                const searchParams = new URLSearchParams(window.location.search);
                                searchParams.delete('error');
                                const remaining = searchParams.toString();
                                cleanUrl += remaining ? '?' + remaining : '';
                            }
                            window.history.replaceState({}, document.title, cleanUrl);
                        }

                        await this.verifySession(true);
                        
                        // Periodic poller for active campaigns sending
                        setInterval(async () => {
                            if (this.authenticated && this.activeTab === 'campaigns') {
                                const hasActive = this.campaigns && this.campaigns.some(c => c.status === 'sending' || c.status === 'flushing');
                                if (hasActive) {
                                    await this.fetchCampaigns();
                                }
                            }
                        }, 4000);
                    } finally {
                        this.loadingSession = false;
                    }
                },
                
                async submitSetupWizard() {
                    if (!this.setupForm.admin_email || !this.setupForm.admin_password) {
                        this.showToast('Administrator email and password required', 'error');
                        return;
                    }
                    try {
                        const res = await fetch('/api/auth/setup', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(this.setupForm)
                        });
                        
                        if (!res.ok) {
                            const err = await res.json();
                            throw new Error(err.detail || 'Setup onboarding failed');
                        }
                        
                        await res.json();
                        this.token = null;
                        localStorage.removeItem('polypress_token');
                        this.setupCompleted = true;
                        await this.verifySession();
                        this.showToast('PolyPress setup completed! Welcome aboard.');
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async runProxyCheck(mode, applyDetected = false) {
                    this.proxyCheckState.testing = true;
                    this.proxyCheckState.error = '';
                    try {
                        const endpoint = mode === 'setup' ? '/api/setup/proxy-check' : '/api/admin/proxy-check';
                        const rawTrust = mode === 'setup' ? (this.setupForm.trusted_proxy_ips || '') : (this.globalSettings.trusted_proxy_ips || '');
                        const url = applyDetected
                            ? endpoint
                            : `${endpoint}?trust=${encodeURIComponent(rawTrust.trim())}&spoofProbe=1`;
                        const headers = mode === 'admin' ? this.getAuthHeaders() : {};
                        if (!applyDetected) {
                            headers['X-Forwarded-For'] = '198.51.100.77';
                        }
                        const res = await fetch(url, { headers });
                        const data = await res.json();
                        if (!res.ok) {
                            this.proxyCheckState.error = data.detail || 'Proxy check failed';
                        } else {
                            this.proxyCheckState.result = data;
                            if (applyDetected && data.suggestedSubnet) {
                                if (mode === 'setup') {
                                    this.setupForm.trusted_proxy_ips = data.suggestedSubnet;
                                } else {
                                    this.globalSettings.trusted_proxy_ips = data.suggestedSubnet;
                                }
                            }
                        }
                    } catch (e) {
                        this.proxyCheckState.error = 'Failed to contact proxy diagnostics endpoint';
                    } finally {
                        this.proxyCheckState.testing = false;
                    }
                },
                
                async loadGlobalConfig() {
                    try {
                        const res = await fetch('/api/auth/public-settings');
                        if (res.ok) {
                            const data = await res.json();
                            this.globalSettings.app_name = data.app_name || 'PolyPress';
                            this.globalSettings.app_logo = data.app_logo;
                            this.globalSettings.oidc_enabled = data.oidc_enabled;
                            this.globalSettings.local_login_enabled = data.local_login_enabled !== undefined ? data.local_login_enabled : true;
                            document.title = this.globalSettings.app_name;
                            const favicon = document.querySelector("link[rel='icon']");
                            if (favicon) {
                                favicon.href = this.globalSettings.app_logo || '/branding/logo.png';
                            }
                        }
                    } catch(e) {
                        console.error('Failed to load public settings:', e);
                    }
                },
                
                showToast(message, type = 'success') {
                    const id = Date.now() + Math.random();
                    this.toasts.push({ id, message, type });
                    setTimeout(() => {
                        this.toasts = this.toasts.filter(t => t.id !== id);
                    }, 3000);
                    this.refreshIcons();
                },
                
                async handleLogin() {
                    this.loginError = '';
                    const emailEl = document.getElementById('login_email');
                    const passEl = document.getElementById('login_password');
                    const emailVal = (this.loginForm.email || (emailEl ? emailEl.value : '') || '').trim();
                    const passVal = this.loginForm.password || (passEl ? passEl.value : '') || '';
                    this.loginForm.email = emailVal;
                    this.loginForm.password = passVal;
                    if (!emailVal || !passVal) {
                        this.loginError = 'Please enter both your email address and password.';
                        this.showToast(this.loginError, 'error');
                        return;
                    }
                    this.loggingIn = true;
                    try {
                        const res = await fetch('/api/auth/login', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ email: emailVal, password: passVal })
                        });
                        
                        if (!res.ok) {
                            const err = await res.json().catch(() => ({}));
                            throw new Error(err.detail || `Authentication failed (HTTP ${res.status})`);
                        }
                        
                        const data = await res.json();
                        if (data.status === 'totp_required') {
                            this.totpRequired = true;
                            this.totpForm.email = data.email;
                            this.totpForm.challenge_token = data.challenge_token || '';
                            this.totpForm.code = '';
                            this.showToast('2FA verification code required');
                        } else {
                            this.token = null;
                            localStorage.removeItem('polypress_token');
                            this.loadingSession = true;
                            try {
                                await this.verifySession();
                            } finally {
                                this.loadingSession = false;
                            }
                            if (this.authenticated) {
                                this.showToast('Login successful!');
                            } else {
                                this.loginError = 'Session verification failed. Please try signing in again.';
                                this.showToast(this.loginError, 'error');
                            }
                        }
                    } catch(e) {
                        this.loginError = e.message || 'Authentication failed';
                        this.showToast(this.loginError, 'error');
                    } finally {
                        this.loggingIn = false;
                    }
                },
                
                async handleTotpVerify() {
                    this.loginError = '';
                    try {
                        const res = await fetch('/api/auth/totp-verify', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({
                                challenge_token: this.totpForm.challenge_token,
                                email: this.totpForm.email,
                                code: this.totpForm.code
                            })
                        });
                        
                        if (!res.ok) {
                            const err = await res.json().catch(() => ({}));
                            throw new Error(err.detail || 'Invalid 2FA code');
                        }
                        
                        await res.json();
                        this.token = null;
                        localStorage.removeItem('polypress_token');
                        this.totpRequired = false;
                        this.loadingSession = true;
                        try {
                            await this.verifySession();
                        } finally {
                            this.loadingSession = false;
                        }
                        if (this.authenticated) {
                            this.showToast('2FA Verification successful!');
                        } else {
                            this.loginError = 'Session verification failed. Please try signing in again.';
                            this.showToast(this.loginError, 'error');
                        }
                    } catch(e) {
                        this.loginError = e.message || 'Invalid 2FA code';
                        this.showToast(this.loginError, 'error');
                    }
                },

                async handleForgotPasswordSubmit() {
                    try {
                        const res = await fetch('/api/auth/forgot-password', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ email: this.forgotPasswordEmail })
                        });
                        const data = await res.json();
                        if (res.ok) {
                            this.showToast(data.detail || 'Reset link sent successfully!');
                            this.showForgotPasswordView = false;
                        } else {
                            this.showToast(data.detail || 'Failed to request reset', 'error');
                        }
                    } catch (e) {
                        this.showToast('Network error requested forgot password', 'error');
                    }
                },

                async handleResetPasswordSubmit() {
                    if (this.resetPasswordForm.password !== this.resetPasswordForm.confirmPassword) {
                        this.showToast('Passwords do not match!', 'error');
                        return;
                    }
                    try {
                        const res = await fetch('/api/auth/reset-password', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify({ token: this.resetPasswordToken, password: this.resetPasswordForm.password })
                        });
                        const data = await res.json();
                        if (res.ok) {
                            this.showToast(data.detail || 'Password reset successfully!');
                            this.showResetPasswordView = false;
                            this.resetPasswordForm.password = '';
                            this.resetPasswordForm.confirmPassword = '';
                            this.resetPasswordToken = '';
                            window.location.hash = '';
                        } else {
                            this.showToast(data.detail || 'Failed to reset password', 'error');
                        }
                    } catch (e) {
                        this.showToast('Network error resetting password', 'error');
                    }
                },

                async initiateTotpSetup() {
                    try {
                        const res = await fetch('/api/auth/totp/setup', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        const data = await res.json();
                        this.totpSetup.secret = data.secret;
                        this.totpSetup.uri = data.uri;
                        this.totpSetup.code = '';
                        this.totpSetup.current_password = '';
                        this.totpSetup.step = 2;
                        
                        // Render QR Code locally offline
                        this.$nextTick(() => {
                            const qrContainer = document.getElementById("totp-qrcode");
                            if (qrContainer) {
                                qrContainer.innerHTML = '';
                                new QRCode(qrContainer, {
                                    text: data.uri,
                                    width: 160,
                                    height: 160,
                                    colorDark: "#0b111e",
                                    colorLight: "#ffffff",
                                    correctLevel: QRCode.CorrectLevel.M
                                });
                            }
                        });
                    } catch(e) {
                        this.showToast('Failed to start 2FA setup', 'error');
                    }
                },
                
                async enableTotp() {
                    try {
                        const res = await fetch('/api/auth/totp/enable', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                secret: this.totpSetup.secret,
                                code: this.totpSetup.code,
                                current_password: this.totpSetup.current_password
                            })
                        });
                        if (res.ok) {
                            this.showToast('Two-Factor Authentication is active!');
                            this.user.totp_enabled = true;
                            this.totpSetup.code = '';
                            this.totpSetup.current_password = '';
                            this.totpSetup.step = 1;
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Invalid verification code');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async disableTotp() {
                    try {
                        const res = await fetch('/api/auth/totp/disable', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                code: this.totpSetup.code
                            })
                        });
                        if (res.ok) {
                            this.showToast('Two-Factor Authentication has been disabled.');
                            this.user.totp_enabled = false;
                            this.totpSetup.code = '';
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Invalid verification code');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async runDnsDiagnostics() {
                    this.dnsTesting = true;
                    try {
                        const res = await fetch('/api/tenants/my/dns-test', {
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.dnsTestResults = await res.json();
                            this.showToast('DNS diagnostics complete');
                        }
                    } catch(e) {
                        this.showToast('DNS diagnostics query failed', 'error');
                    } finally {
                        this.dnsTesting = false;
                    }
                },
                
                async fetchOutboxQueue() {
                    try {
                        const res = await fetch('/api/tenants/my/queue', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.outboxQueue = await res.json();
                        }
                    } catch(e) {}
                },
                
                async purgeQueueItem(id) {
                    if (!await this.askConfirm('Remove this message from the outbound sending queue?', 'Confirm Purging Queue Item', true)) return;
                    try {
                        const res = await fetch(`/api/tenants/my/queue/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Queue item purged');
                            await this.fetchOutboxQueue();
                        }
                    } catch(e) {}
                },
                
                async flushTenantQueue() {
                    if (!await this.askConfirm('Force immediate retry for all pending and deferred items in the outbox queue?', 'Flush Sending Queue')) return;
                    try {
                        const res = await fetch('/api/tenants/my/flush-queue', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.showToast(data.detail || 'Queue flushed successfully');
                            await this.fetchOutboxQueue();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to flush queue', true);
                        }
                    } catch(e) {
                        this.showToast('Error flushing queue', true);
                    }
                },

                openPurgeQueueModal() {
                    this.purgeOptionMarkFailed = false;
                    this.modals.purgeQueue = true;
                },

                async confirmPurgeQueue() {
                    this.modals.purgeQueue = false;
                    try {
                        const res = await fetch('/api/tenants/my/purge-queue', {
                            method: 'POST',
                            headers: { ...this.getAuthHeaders(), 'Content-Type': 'application/json' },
                            body: JSON.stringify({ mark_failed: this.purgeOptionMarkFailed })
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.showToast(data.detail || 'Queue purged');
                            await this.fetchOutboxQueue();
                            if (this.listSelected) {
                                await this.fetchSubscribers();
                            }
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to purge queue', true);
                        }
                    } catch(e) {
                        this.showToast('Error purging queue', true);
                    }
                },

                // Subscriber Bulk Selection & Action Handlers
                toggleSubscriberSelection(subId) {
                    if (this.subscribersSelectAllState === 'all') {
                        this.subscribersSelectAllState = 'none';
                        this.subscribersSelected = this.subscribers.map(s => s.id).filter(id => id !== subId);
                        return;
                    }
                    const idx = this.subscribersSelected.indexOf(subId);
                    if (idx > -1) {
                        this.subscribersSelected.splice(idx, 1);
                    } else {
                        this.subscribersSelected.push(subId);
                    }
                    if (this.subscribersSelected.length === this.subscribers.length && this.subscribers.length > 0) {
                        this.subscribersSelectAllState = 'page';
                    } else {
                        this.subscribersSelectAllState = 'none';
                    }
                },

                toggleSelectAllSubscribers(targetState = null) {
                    if (targetState === 'all') {
                        this.subscribersSelectAllState = 'all';
                        this.subscribersSelected = this.subscribers.map(s => s.id);
                        return;
                    }
                    if (this.subscribersSelectAllState === 'none') {
                        this.subscribersSelectAllState = 'page';
                        this.subscribersSelected = this.subscribers.map(s => s.id);
                    } else if (this.subscribersSelectAllState === 'page' && this.subscribersCount > this.subscribers.length) {
                        this.subscribersSelectAllState = 'all';
                    } else {
                        this.subscribersSelectAllState = 'none';
                        this.subscribersSelected = [];
                    }
                },

                clearSubscriberSelection() {
                    this.subscribersSelected = [];
                    this.subscribersSelectAllState = 'none';
                },

                async executeSubscriberBulkAction(action, extraPayload = {}) {
                    if (!this.listSelected) return;
                    if (this.subscribersSelected.length === 0 && this.subscribersSelectAllState !== 'all') {
                        this.showToast('No subscribers selected', true);
                        return;
                    }
                    
                    const payload = {
                        action: action,
                        select_all_matching: this.subscribersSelectAllState === 'all',
                        subscriber_ids: this.subscribersSelected,
                        search: this.subscribersSearch,
                        status: this.subscribersFilterStatus,
                        engagement: this.subscribersFilterEngagement,
                        tag: this.subscribersFilterTag,
                        ...extraPayload
                    };
                    
                    try {
                        const res = await fetch(`/api/lists/${this.listSelected}/bulk-action`, {
                            method: 'POST',
                            headers: { ...this.getAuthHeaders(), 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.showToast(data.detail || 'Bulk action completed');
                            this.clearSubscriberSelection();
                            await this.fetchSubscribers();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Bulk action failed', true);
                        }
                    } catch(e) {
                        this.showToast('Error performing bulk action', true);
                    }
                },

                async bulkDeleteSubscribers() {
                    const countText = this.subscribersSelectAllState === 'all' ? `all ${this.subscribersCount} matching` : `${this.subscribersSelected.length}`;
                    if (!await this.askConfirm(`Permanently delete ${countText} subscriber(s)?`, 'Confirm Bulk Delete', true)) return;
                    await this.executeSubscriberBulkAction('delete');
                },

                async bulkChangeSubscriberStatus(newStatus) {
                    if (!newStatus) return;
                    const countText = this.subscribersSelectAllState === 'all' ? `all ${this.subscribersCount} matching` : `${this.subscribersSelected.length}`;
                    if (!await this.askConfirm(`Set status to '${newStatus}' for ${countText} subscriber(s)?`, 'Confirm Status Change')) return;
                    await this.executeSubscriberBulkAction('status', { new_status: newStatus });
                },

                async bulkAddSubscriberTag() {
                    const tagName = await this.askPrompt('Enter tag name to add to selected contacts:', 'e.g. VIP', 'Add Tag');
                    if (!tagName || !tagName.trim()) return;
                    await this.executeSubscriberBulkAction('add_tag', { tag_name: tagName.trim() });
                },

                async bulkRemoveSubscriberTag() {
                    const tagName = await this.askPrompt('Enter tag name to remove from selected contacts:', 'e.g. VIP', 'Remove Tag');
                    if (!tagName || !tagName.trim()) return;
                    await this.executeSubscriberBulkAction('remove_tag', { tag_name: tagName.trim() });
                },

                // Campaign Bulk Selection & Action Handlers
                toggleCampaignSelection(campaignId) {
                    if (this.campaignsSelectAllState === 'all') {
                        this.campaignsSelectAllState = 'none';
                        this.campaignsSelected = this.campaigns.map(c => c.id).filter(id => id !== campaignId);
                        return;
                    }
                    const idx = this.campaignsSelected.indexOf(campaignId);
                    if (idx > -1) {
                        this.campaignsSelected.splice(idx, 1);
                    } else {
                        this.campaignsSelected.push(campaignId);
                    }
                    if (this.campaignsSelected.length === this.campaigns.length && this.campaigns.length > 0) {
                        this.campaignsSelectAllState = 'page';
                    } else {
                        this.campaignsSelectAllState = 'none';
                    }
                },

                toggleSelectAllCampaigns() {
                    if (this.campaignsSelectAllState === 'none') {
                        this.campaignsSelectAllState = 'all';
                        this.campaignsSelected = this.campaigns.map(c => c.id);
                    } else {
                        this.campaignsSelectAllState = 'none';
                        this.campaignsSelected = [];
                    }
                },

                clearCampaignSelection() {
                    this.campaignsSelected = [];
                    this.campaignsSelectAllState = 'none';
                },

                async executeCampaignBulkAction(action) {
                    if (this.campaignsSelected.length === 0 && this.campaignsSelectAllState !== 'all') {
                        this.showToast('No campaigns selected', true);
                        return;
                    }
                    
                    const payload = {
                        action: action,
                        select_all_matching: this.campaignsSelectAllState === 'all',
                        campaign_ids: this.campaignsSelected
                    };
                    
                    try {
                        const res = await fetch('/api/campaigns/bulk-action', {
                            method: 'POST',
                            headers: { ...this.getAuthHeaders(), 'Content-Type': 'application/json' },
                            body: JSON.stringify(payload)
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.showToast(data.detail || 'Campaign bulk action completed');
                            this.clearCampaignSelection();
                            await this.fetchCampaigns();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Bulk action failed', true);
                        }
                    } catch(e) {
                        this.showToast('Error performing campaign bulk action', true);
                    }
                },

                async bulkDeleteCampaigns() {
                    const countText = this.campaignsSelectAllState === 'all' ? `all ${this.campaigns.length}` : `${this.campaignsSelected.length}`;
                    if (!await this.askConfirm(`Delete ${countText} selected campaign(s)? (Drafts/Completed only)`, 'Confirm Bulk Delete', true)) return;
                    await this.executeCampaignBulkAction('delete');
                },

                async bulkCancelCampaigns() {
                    const countText = this.campaignsSelectAllState === 'all' ? `all ${this.campaigns.length}` : `${this.campaignsSelected.length}`;
                    if (!await this.askConfirm(`Cancel sending broadcasts for ${countText} campaign(s)?`, 'Confirm Cancel Broadcasts', true)) return;
                    await this.executeCampaignBulkAction('cancel');
                },
                
                async openPreviewModal() {
                    if (this.isEditingOptIn || this.isEditingFooter) {
                        this.previewIframeSrc = 'about:blank';
                        this.modals.campaignPreview = true;
                        this.refreshIcons();
                        setTimeout(() => {
                            const iframe = document.getElementById('previewIframe');
                            if (iframe) {
                                let html = '';
                                if (this.isEditingFooter) {
                                    let footerHtml = '';
                                    if (this.tenant.email_footer_is_custom_html) {
                                        footerHtml = this.tenant.email_footer_custom_html || '';
                                    } else {
                                        footerHtml = compileBlocksToHtml(this.editorBlocks, null, true);
                                    }
                                    html = compileBlocksToHtml(
                                        [
                                            { type: 'heading', text: 'Campaign Content Placeholder', align: 'center', color: '#111827', size: '22px' },
                                            { type: 'paragraph', text: 'This is placeholder campaign content to demonstrate how your customized footer appears at the bottom of outgoing emails.', align: 'center', color: '#4b5563', size: '14px' }
                                        ],
                                        footerHtml
                                    );
                                } else {
                                    if (this.tenant.double_opt_in_is_custom_html) {
                                        html = this.tenant.double_opt_in_custom_html || '';
                                    } else {
                                        html = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                                    }
                                }
                                const mockHtml = sanitizeFullHtmlForPreview(html.replaceAll('{{confirm_url}}', 'https://newsletter.yourdomain.com/api/embed/confirm-optin/mock_token').replaceAll('{confirm_url}', 'https://newsletter.yourdomain.com/api/embed/confirm-optin/mock_token'));
                                iframe.srcdoc = mockHtml;
                            }
                        }, 150);
                        return;
                    }
                    
                    await this.saveCampaignDraft();
                    this.previewVariantId = this.activeEditorVariantId || 'A';
                    this.modals.campaignPreview = true;
                    await this.$nextTick();
                    await this.updatePreviewIframe();
                    this.refreshIcons();
                },
                
                async updatePreviewIframe() {
                    if (!this.editingCampaign || !this.editingCampaign.id) return;
                    const url = `/api/campaigns/${this.editingCampaign.id}/preview?mock_name=${encodeURIComponent(this.mockPreviewFields.name)}&mock_email=${encodeURIComponent(this.mockPreviewFields.email)}&variant=${encodeURIComponent(this.previewVariantId)}&_t=${Date.now()}`;
                    try {
                        const res = await fetch(url, { headers: this.getAuthHeaders(false) });
                        const html = res.ok ? await res.text() : '<p style="padding:20px;color:#ef4444;">Failed to load preview.</p>';
                        const iframe = document.getElementById('previewIframe');
                        if (iframe) iframe.srcdoc = sanitizeFullHtmlForPreview(html);
                    } catch (e) {}
                },
                
                async fetchSslStatus() {
                    try {
                        const res = await fetch('/api/ssl/status', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.sslStatus = await res.json();
                        }
                    } catch(e) {}
                },
                
                async generateSslCertificate() {
                    if (!this.sslForm.domain || !this.sslForm.email) {
                        this.showToast('Domain name and email address are required', 'error');
                        return;
                    }
                    
                    this.sslGenerating = true;
                    this.acmeLogs = ['[Console] Starting ACME SSL request...'];
                    
                    let pollInterval = setInterval(async () => {
                        try {
                            const res = await fetch('/api/ssl/logs', { headers: this.getAuthHeaders() });
                            if (res.ok) {
                                this.acmeLogs = await res.json();
                                setTimeout(() => {
                                    const consoleEl = document.getElementById('acme-console');
                                    if (consoleEl) consoleEl.scrollTop = consoleEl.scrollHeight;
                                }, 50);
                            }
                        } catch(e) {}
                    }, 1000);
                    
                    try {
                        const res = await fetch('/api/ssl/generate', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.sslForm)
                        });
                        
                        clearInterval(pollInterval);
                        
                        if (res.ok) {
                            const data = await res.json();
                            this.acmeLogs = data.logs;
                            if (data.status === 'success') {
                                this.showToast('SSL Certificate generated successfully!');
                            } else {
                                this.showToast('SSL Certificate generation failed', 'error');
                            }
                        } else {
                            this.showToast('SSL Request failed', 'error');
                        }
                    } catch(e) {
                        clearInterval(pollInterval);
                        this.showToast(e.message, 'error');
                    } finally {
                        this.sslGenerating = false;
                        await this.fetchSslStatus();
                    }
                },
                
                async fetchDeveloperConsole() {
                    try {
                        const resKeys = await fetch('/api/developer/keys', { headers: this.getAuthHeaders() });
                        if (resKeys.ok) this.apiKeys = await resKeys.json();
                        
                        const resHooks = await fetch('/api/developer/webhooks', { headers: this.getAuthHeaders() });
                        if (resHooks.ok) this.webhooks = await resHooks.json();

                        await this.fetchWebhookDeliveries();
                    } catch(e) {}
                },

                async fetchWebhookDeliveries() {
                    try {
                        const res = await fetch('/api/developer/webhooks/deliveries?limit=25', { headers: this.getAuthHeaders() });
                        if (res.ok) this.webhookDeliveries = await res.json();
                    } catch(e) {}
                },

                async retryWebhookDelivery(deliveryId) {
                    try {
                        const res = await fetch(`/api/developer/webhooks/deliveries/${encodeURIComponent(deliveryId)}/retry`, {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Webhook delivery queued for immediate retry');
                            await this.fetchWebhookDeliveries();
                        } else {
                            const err = await res.json().catch(() => ({}));
                            this.showToast(err.detail || 'Retry failed', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async generateApiKey() {
                    const name = await this.askPrompt('Enter a label/name for this API Key:', 'landing-page-sync', 'Generate API Key');
                    if (!name) return;
                    
                    try {
                        const res = await fetch('/api/developer/keys', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({ name: name })
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.newlyCreatedKey = data.key;
                            this.showToast('API Key generated successfully');
                            await this.fetchDeveloperConsole();
                        } else {
                            this.showToast('Failed to generate key', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async revokeApiKey(id) {
                    if (!await this.askConfirm('Are you sure you want to revoke this API Key? Any programmatic integrations using it will immediately stop working.', 'Revoke API Key', true)) return;
                    try {
                        const res = await fetch(`/api/developer/keys/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('API Key revoked');
                            if (this.newlyCreatedKey && this.apiKeys.find(k => k.id === id)) {
                                this.newlyCreatedKey = '';
                            }
                            await this.fetchDeveloperConsole();
                        }
                    } catch(e) {}
                },
                
                openCreateWebhookModal() {
                    this.webhookForm = { url: '', events_str: '*' };
                    this.modals.createWebhook = true;
                    this.refreshIcons();
                },
                
                async submitCreateWebhook() {
                    if (!this.webhookForm.url) {
                        this.showToast('Destination URL is required', 'error');
                        return;
                    }
                    const events = this.webhookForm.events_str.split(',').map(e => e.trim()).filter(e => e.length > 0);
                    try {
                        const res = await fetch('/api/developer/webhooks', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({ url: this.webhookForm.url, events: events })
                        });
                        if (res.ok) {
                            this.modals.createWebhook = false;
                            this.showToast('Webhook endpoint configured');
                            await this.fetchDeveloperConsole();
                        } else {
                            const data = await res.json();
                            this.showToast(data.detail || 'Failed to create webhook', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async deleteWebhook(id) {
                    if (!await this.askConfirm('Are you sure you want to delete this webhook subscription?', 'Delete Webhook Subscription', true)) return;
                    try {
                        const res = await fetch(`/api/developer/webhooks/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Webhook subscription deleted');
                            await this.fetchDeveloperConsole();
                        }
                    } catch(e) {}
                },
                
                async triggerOidcLogin() {
                    this.loginError = '';
                    try {
                        const res = await fetch('/api/auth/oidc/url');
                        let data = {};
                        try {
                            data = await res.json();
                        } catch (_) {}
                        if (!res.ok || !data.url) {
                            const errMsg = data.detail || 'Failed to start OIDC login.';
                            this.loginError = errMsg;
                            this.showToast(errMsg, 'error');
                            return;
                        }
                        window.location.href = data.url;
                    } catch(e) {
                        this.loginError = 'Failed to start OIDC redirect';
                        this.showToast('Failed to start OIDC redirect', 'error');
                    }
                },
                
                async handleLogout(silent = false) {
                    if (this.diagnosticsIntervalId) {
                        clearInterval(this.diagnosticsIntervalId);
                        this.diagnosticsIntervalId = null;
                    }
                    if (this.chartTimeoutId) {
                        clearTimeout(this.chartTimeoutId);
                        this.chartTimeoutId = null;
                    }
                    if (this.reportsChartTimeoutId) {
                        clearTimeout(this.reportsChartTimeoutId);
                        this.reportsChartTimeoutId = null;
                    }
                    localStorage.removeItem('polypress_token');
                    this.token = null;
                    this.authenticated = false;
                    this.user = {};
                    this.tenant = {};
                    this.loginForm = { email: '', password: '' };
                    this.schemaBypassForm = { email: '', password: '', totp_code: '' };
                    if (!silent) {
                        try {
                            await fetch('/api/auth/logout', {
                                method: 'POST',
                                headers: { 'X-Requested-With': 'PolyPress-SPA' }
                            });
                        } catch (e) {}
                        this.showToast('Signed out successfully.');
                    }
                },
                
                async verifySession(silent = false) {
                    try {
                        const res = await fetch('/api/auth/me', {
                            headers: this.getAuthHeaders(false)
                        });
                        
                        if (!res.ok) throw new Error('Session expired');
                        
                        const data = await res.json();
                        this.user = data;
                        this.authenticated = true;
                    } catch(e) {
                        await this.handleLogout(silent);
                        return;
                    }
                        
                    // Handle pending approval block
                    if (this.user.role === 'pending') {
                        this.switchTab('pending_approval');
                        return;
                    }
                    
                    try {
                        // Retrieve saved host admin mode preference (Super Admin only)
                        if (this.user.role === 'super_admin') {
                            const savedHostMode = localStorage.getItem('polypress_host_admin_mode');
                            this.hostAdminMode = savedHostMode !== 'false';
                        } else {
                            this.hostAdminMode = false;
                        }
                        
                        // Fetch accessible tenants (accessible to all logged-in users)
                        try {
                            const endpoint = (this.user && this.user.role === 'super_admin') ? '/api/tenants' : '/api/tenants/accessible';
                            const tenantsRes = await fetch(endpoint, { headers: this.getAuthHeaders(false) });
                            if (tenantsRes.ok) {
                                this.tenants = await tenantsRes.json();
                            }
                        } catch (e) {
                            console.error('Failed to fetch accessible tenants:', e);
                        }

                        if (this.user.role === 'super_admin') {
                            this.fetchGlobalSettings();
                            this.fetchUpdateStatus().then(() => {
                                if (this.updateStatus && this.updateStatus.update_available) {
                                    const msg = this.updateStatus.is_docker
                                        ? 'New container image available! Pull the latest Docker image to upgrade.'
                                        : 'System Update Available! Go to Admin Panel to install.';
                                    this.showToast(msg, 'info');
                                }
                            }).catch(() => {});
                        }
                        
                        // Load saved tenant context if not in host admin mode
                        if (!this.hostAdminMode) {
                            const savedTenant = localStorage.getItem('polypress_active_tenant');
                            if (savedTenant) {
                                const parsed = parseInt(savedTenant);
                                if (this.tenants.some(t => t.id === parsed)) {
                                    this.activeTenantId = parsed;
                                } else if (this.tenants.length > 0) {
                                    this.activeTenantId = this.tenants[0].id;
                                }
                            } else if (this.tenants.length > 0) {
                                this.activeTenantId = this.tenants[0].id;
                            }
                        }
                        
                        // Load tenant context, workspace lists/campaigns/automations, and dashboard metrics in parallel
                        const initTasks = [];
                        if (this.user.role === 'super_admin' && this.hostAdminMode) {
                            this.tenant = { name: 'PolyPress Console' };
                        } else {
                            initTasks.push(this.fetchTenant());
                        }
                        initTasks.push(
                            this.fetchCampaigns(),
                            this.fetchLists(),
                            this.fetchAutomations(),
                            this.loadDashboardMetrics(),
                        );
                        await Promise.all(initTasks);
                        
                        this.switchTab('dashboard', true);
                    } catch(loadErr) {
                        console.error('Post-login initialization warning:', loadErr);
                        this.activeTab = 'dashboard';
                        this.refreshIcons();
                    }
                },
                
                getAuthHeaders(includeJson = true) {
                    const headers = {
                        'X-Requested-With': 'PolyPress-SPA'
                    };
                    if (includeJson) {
                        headers['Content-Type'] = 'application/json';
                    }
                    if (this.user && (this.user.role !== 'super_admin' || !this.hostAdminMode) && this.activeTenantId) {
                        headers['X-PolyPress-Tenant-Id'] = String(this.activeTenantId);
                    }
                    return headers;
                },
                
                async toggleHostAdminMode() {
                    this.hostAdminMode = !this.hostAdminMode;
                    localStorage.setItem('polypress_host_admin_mode', this.hostAdminMode);
                    
                    // Reset selected context if switching back to host admin mode
                    if (this.hostAdminMode) {
                        this.activeTenantId = null;
                        this.tenant = { name: 'PolyPress Console' };
                        this.switchTab('dashboard', true);
                        this.fetchTenants();
                        this.fetchGlobalSettings();
                        await Promise.all([
                            this.fetchCampaigns(),
                            this.fetchLists(),
                            this.fetchAutomations(),
                            this.loadDashboardMetrics(),
                        ]);
                    } else {
                        // Switching to client workspace mode: select first tenant if any
                        if (this.tenants.length > 0 && !this.activeTenantId) {
                            this.activeTenantId = this.tenants[0].id;
                        }
                        await this.changeActiveTenantContext();
                    }
                    this.refreshIcons();
                },
                
                async changeActiveTenantContext() {
                    this.dnsTestResults = {
                        mx: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                        spf: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] }, spf_warning: '' },
                        dkim: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                        dmarc: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                        ptr: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } },
                        blacklist: { status: 'missing', sources: { local: [], cloudflare: [], google: [], quad9: [] } }
                    };
                    if (this.activeTenantId) {
                        localStorage.setItem('polypress_active_tenant', this.activeTenantId);
                    } else {
                        localStorage.removeItem('polypress_active_tenant');
                    }
                    
                    try {
                        if (this.user.role === 'super_admin' && this.hostAdminMode) {
                            this.tenant = { name: 'PolyPress Console' };
                        } else {
                            await this.fetchTenant();
                        }
                    } catch(e) {
                        this.tenant = { name: 'PolyPress Console' };
                    }
                    
                    // Clear list selections (Bug 8)
                    this.listSelected = null;
                    this.listSelectedName = '';
                    this.listSelectedFields = [];
                    this.subscribers = [];
                    this.subscribersCount = 0;
                    
                    // Re-load data in selected tenant context
                    await Promise.all([
                        this.fetchCampaigns(),
                        this.fetchLists(),
                        this.fetchAutomations(),
                        this.loadDashboardMetrics(),
                    ]);
                    
                    if (this.activeTab === 'reports') {
                        await Promise.all([
                            this.fetchReportData(),
                            this.loadReportSettings(),
                        ]);
                    } else {
                        this.switchTab('dashboard', true);
                    }
                    this.refreshIcons();
                },

                // User Management CRUD Actions
                async fetchUsers() {
                    try {
                        const res = await fetch('/api/admin/users', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.usersList = await res.json();
                        }
                        this.refreshIcons();
                    } catch(e) {
                        this.showToast('Failed to load user list', 'error');
                    }
                },
                
                openAddUserModal() {
                    const defaultTid = this.activeTenantId || this.user.tenant_id;
                    this.userForm = { 
                        id: null, 
                        email: '', 
                        name: '', 
                        password: '', 
                        role: 'tenant_user', 
                        tenant_id: defaultTid,
                        allowed_tenants: defaultTid ? [parseInt(defaultTid)] : [],
                        auth_type: 'local'
                    };
                    this.userModalOpen = true;
                    this.refreshIcons();
                },
                
                openEditUserModal(user) {
                    this.userForm = { 
                        id: user.id, 
                        email: user.email, 
                        name: user.name, 
                        password: '', 
                        role: user.role, 
                        tenant_id: user.tenant_id,
                        allowed_tenants: user.allowed_tenants || (user.tenant_id ? [user.tenant_id] : []),
                        auth_type: user.auth_type || 'local'
                    };
                    this.userModalOpen = true;
                    this.refreshIcons();
                },
                
                toggleUserFormTenant(id) {
                    if (!this.userForm.allowed_tenants) {
                        this.userForm.allowed_tenants = [];
                    }
                    const idx = this.userForm.allowed_tenants.indexOf(id);
                    if (idx > -1) {
                        this.userForm.allowed_tenants.splice(idx, 1);
                    } else {
                        this.userForm.allowed_tenants.push(id);
                    }
                    if (this.userForm.allowed_tenants.length > 0) {
                        this.userForm.tenant_id = this.userForm.allowed_tenants[0];
                    } else {
                        this.userForm.tenant_id = null;
                    }
                },
                
                async saveUser() {
                    if (!this.userForm.email || !this.userForm.name) {
                        this.showToast('Name and email are required', 'error');
                        return;
                    }
                    if (!this.userForm.id && this.userForm.auth_type === 'local' && !this.userForm.password) {
                        this.showToast('Password is required for new local credentials users', 'error');
                        return;
                    }
                    
                    try {
                        const isEdit = !!this.userForm.id;
                        const url = isEdit ? `/api/admin/users/${this.userForm.id}` : '/api/admin/users';
                        const method = isEdit ? 'PUT' : 'POST';
                        
                        const res = await fetch(url, {
                            method: method,
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.userForm)
                        });
                        
                        if (res.ok) {
                            this.showToast(isEdit ? 'User updated successfully' : 'User created successfully');
                            this.userModalOpen = false;
                            await this.fetchUsers();
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed to save user');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async updateUser(user) {
                    try {
                        const res = await fetch(`/api/admin/users/${user.id}`, {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(user)
                        });
                        if (res.ok) {
                            this.showToast('User updated');
                            await this.fetchUsers();
                        } else {
                            throw new Error('Failed to update user');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                        await this.fetchUsers();
                    }
                },
                
                async deleteUser(userId) {
                    if (!await this.askConfirm('Are you sure you want to delete this user?', 'Delete User Account', true)) return;
                    try {
                        const res = await fetch(`/api/admin/users/${userId}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('User deleted successfully');
                            await this.fetchUsers();
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed to delete user');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async resetUser2FA(user) {
                    if (!await this.askConfirm(`Are you sure you want to reset 2FA for ${user.name}? They will be able to log in without a 2FA prompt.`, 'Reset User 2FA', true)) return;
                    try {
                        const res = await fetch(`/api/admin/users/${user.id}`, {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({ reset_2fa: true })
                        });
                        if (res.ok) {
                            this.showToast('2FA has been disabled for this user');
                            await this.fetchUsers();
                        } else {
                            throw new Error('Failed to reset 2FA');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                // Profile Settings Actions
                openProfileModal() {
                    this.profileForm = { name: this.user.name, current_password: '', password: '' };
                    this.totpSetup = { secret: '', uri: '', code: '', current_password: '', step: 1 };
                    this.profileModalOpen = true;
                    this.refreshIcons();
                },
                
                async saveProfile() {
                    if (!this.profileForm.name) {
                        this.showToast('Name cannot be empty', 'error');
                        return;
                    }
                    try {
                        const payload = { name: this.profileForm.name };
                        if (this.profileForm.password) {
                            payload.current_password = this.profileForm.current_password;
                            payload.password = this.profileForm.password;
                        }
                        
                        const res = await fetch('/api/auth/me', {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(payload)
                        });
                        
                        if (res.ok) {
                            const data = await res.json().catch(() => ({}));
                            if (data && data.access_token && this.token) {
                                this.token = data.access_token;
                            }
                            this.showToast('Profile updated successfully');
                            this.user.name = this.profileForm.name;
                            this.profileForm.current_password = '';
                            this.profileForm.password = '';
                            this.profileModalOpen = false;
                        } else {
                            const err = await res.json().catch(() => ({}));
                            throw new Error(err.detail || 'Failed to update profile');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async fetchDetectedIp() {
                    try {
                        const ipRes = await fetch('/api/tenants/my/detected-ip', { headers: this.getAuthHeaders() });
                        if (ipRes.ok) {
                            const data = await ipRes.json();
                            this.detectedPublicIp = data.public_ip;
                        }
                    } catch(e) {}
                },

                async fetchTenant() {
                    try {
                        const res = await fetch('/api/tenants/my', { headers: this.getAuthHeaders() });
                        if (res.ok) this.tenant = await res.json();
                    } catch(e) {}
                },
                
                async fetchCampaigns() {
                    try {
                        const res = await fetch('/api/campaigns', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.campaigns = await res.json();
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },
                
                async fetchAutomations() {
                    try {
                        const res = await fetch('/api/automations', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.automationsList = await res.json();
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },
                
                async fetchLists() {
                    try {
                        const res = await fetch('/api/lists', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.lists = await res.json();
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },
                
                async fetchTenants() {
                    try {
                        const endpoint = (this.user && this.user.role === 'super_admin') ? '/api/tenants' : '/api/tenants/accessible';
                        const res = await fetch(endpoint, { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.tenants = await res.json();
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },
                
                // Visual Automations flow builder actions
                openCreateAutomationModal() {
                    this.automationForm = { name: '', description: '', list_id: '' };
                    this.modals.createAutomation = true;
                    this.refreshIcons();
                },

                async submitCreateAutomationFlow() {
                    if (!this.automationForm.name) {
                        this.showToast('Name is required.', 'error');
                        return;
                    }
                    try {
                        const res = await fetch('/api/automations', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                name: this.automationForm.name,
                                description: this.automationForm.description,
                                flow_data: {
                                    trigger: {
                                        any_list: false,
                                        list_ids: []
                                    },
                                    nodes: []
                                }
                            })
                        });
                        if (res.ok) {
                            this.modals.createAutomation = false;
                            this.showToast('Automation flow created successfully');
                            await this.fetchAutomations();
                            const newFlow = this.automationsList[0]; // The newest is sorted first
                            if (newFlow) this.startFlowBuilder(newFlow);
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                startFlowBuilder(flow) {
                    this.activeFlowTarget = JSON.parse(JSON.stringify(flow));
                    if (!this.activeFlowTarget.flow_data) {
                        this.activeFlowTarget.flow_data = { trigger: { any_list: false, list_ids: [] }, nodes: [] };
                    }
                    if (!this.activeFlowTarget.flow_data.trigger) {
                        this.activeFlowTarget.flow_data.trigger = { any_list: false, list_ids: [] };
                    }
                    const trig = this.activeFlowTarget.flow_data.trigger;
                    if (trig.list_id === 'any') {
                        trig.any_list = true;
                        trig.list_ids = [];
                    } else if (trig.list_id && (!trig.list_ids || trig.list_ids.length === 0)) {
                        trig.any_list = false;
                        trig.list_ids = [parseInt(trig.list_id)];
                    } else {
                        if (trig.any_list === undefined) trig.any_list = false;
                        if (!trig.list_ids) trig.list_ids = [];
                    }
                    if (!this.activeFlowTarget.flow_data.nodes) {
                        this.activeFlowTarget.flow_data.nodes = [];
                    }
                    this.selectedAutomationNodeId = 'trigger';
                    this.switchTab('automation-builder');
                },

                addAutomationNode(type, parentId = null, branchType = null) {
                    const id = 'node_' + Math.random().toString(36).substr(2, 9);
                    let config = {};
                    if (type === 'delay') {
                        config = { duration_value: 1, duration_unit: 'days' };
                    } else if (type === 'action_send_email') {
                        config = { campaign_id: '' };
                    } else if (type === 'condition') {
                        config = { field: '', operator: 'equals', value: '', conditions: [], enable_else_branch: false };
                    }

                    const newNode = {
                        id: id,
                        type: type,
                        config: config,
                        true_nodes: [],
                        false_nodes: []
                    };

                    if (!parentId) {
                        this.activeFlowTarget.flow_data.nodes.push(newNode);
                    } else {
                        const findAndAdd = (nodes) => {
                            for (let n of nodes) {
                                if (n.id === parentId) {
                                    if (branchType === 'true') {
                                        if (!n.true_nodes) n.true_nodes = [];
                                        n.true_nodes.push(newNode);
                                    } else {
                                        if (!n.false_nodes) n.false_nodes = [];
                                        n.false_nodes.push(newNode);
                                    }
                                    return true;
                                }
                                if (n.type === 'condition') {
                                    if (n.true_nodes && findAndAdd(n.true_nodes)) return true;
                                    if (n.false_nodes && findAndAdd(n.false_nodes)) return true;
                                }
                            }
                            return false;
                        };
                        findAndAdd(this.activeFlowTarget.flow_data.nodes);
                    }

                    this.selectedAutomationNodeId = id;
                    this.refreshIcons();
                },

                addConditionOperation() {
                    const node = this.getSelectedAutomationNode();
                    if (!node) return;
                    if (!node.config.conditions) {
                        node.config.conditions = [];
                    }
                    node.config.conditions.push({
                        field: '',
                        operator: 'equals',
                        value: '',
                        logic: 'and'
                    });
                    this.refreshIcons();
                },

                removeConditionOperation(index) {
                    const node = this.getSelectedAutomationNode();
                    if (!node || !node.config.conditions) return;
                    node.config.conditions.splice(index, 1);
                    this.refreshIcons();
                },

                removeAutomationNode(id) {
                    const removeFromList = (list) => {
                        const idx = list.findIndex(n => n.id === id);
                        if (idx > -1) {
                            list.splice(idx, 1);
                            return true;
                        }
                        for (let n of list) {
                            if (n.type === 'condition') {
                                if (n.true_nodes && removeFromList(n.true_nodes)) return true;
                                if (n.false_nodes && removeFromList(n.false_nodes)) return true;
                            }
                        }
                        return false;
                    };
                    removeFromList(this.activeFlowTarget.flow_data.nodes);
                    if (this.selectedAutomationNodeId === id) {
                        this.selectedAutomationNodeId = 'trigger';
                    }
                    this.refreshIcons();
                },

                getSequentialNodes() {
                    return this.activeFlowTarget && this.activeFlowTarget.flow_data ? (this.activeFlowTarget.flow_data.nodes || []) : [];
                },

                getNodeTypeLabel(type) {
                    if (type === 'delay') return 'Delay Step';
                    if (type === 'action_send_email') return 'Send Email Action';
                    if (type === 'condition') return 'Filter Condition';
                    return 'Node';
                },

                getNodeStyle(node) {
                    let baseStyle = 'border-radius: 8px; padding: 12px 20px; width: 260px; color: #fff; box-shadow: 0 4px 10px rgba(0,0,0,0.3); cursor: pointer; transition: all 0.2s;';
                    if (node.type === 'delay') {
                        baseStyle += ' background: #022c22; border: 2px solid #059669;';
                    } else if (node.type === 'action_send_email') {
                        baseStyle += ' background: #172554; border: 2px solid #2563eb;';
                    } else if (node.type === 'condition') {
                        baseStyle += ' background: #3b0764; border: 2px solid #7c3aed;';
                    } else {
                        baseStyle += ' background: rgba(15, 23, 42, 0.4); border: 2px solid var(--border-glass);';
                    }
                    if (this.selectedAutomationNodeId === node.id) {
                        baseStyle += ' border-color: var(--color-primary) !important; transform: scale(1.02); box-shadow: 0 0 12px rgba(99, 102, 241, 0.4);';
                    }
                    return baseStyle;
                },

                getTriggerNodeStyle() {
                    let baseStyle = 'background: #1e1b4b; border: 2px solid rgba(129, 140, 248, 0.5); border-radius: 8px; padding: 12px 20px; width: 260px; text-align: center; color: #fff; font-weight: 600; box-shadow: 0 4px 10px rgba(0,0,0,0.3); transition: all 0.2s; position: relative; cursor: pointer; display: block; box-sizing: border-box;';
                    if (this.selectedAutomationNodeId === 'trigger') {
                        baseStyle += ' border-color: var(--color-primary) !important; transform: scale(1.02); box-shadow: 0 0 12px rgba(99, 102, 241, 0.4);';
                    }
                    return baseStyle;
                },

                getNodeTitleStyle(type) {
                    if (type === 'delay') return 'color: #34d399;';
                    if (type === 'action_send_email') return 'color: #60a5fa;';
                    if (type === 'condition') return 'color: #c084fc;';
                    return '';
                },

                getNodeDescription(node) {
                    if (node.type === 'delay') {
                        const val = node.config.duration_value || 1;
                        const unit = node.config.duration_unit || 'days';
                        return `Wait for ${val} ${unit}`;
                    }
                    if (node.type === 'action_send_email') {
                        const cid = node.config.campaign_id;
                        if (!cid) return 'Choose campaign to send...';
                        const camp = this.campaigns.find(c => c.id == cid);
                        return camp ? `Send Campaign: "${camp.name}"` : `Send Campaign [ID: ${cid}]`;
                    }
                    if (node.type === 'condition') {
                        if (node.config.conditions && node.config.conditions.length > 0) {
                            let textParts = [];
                            node.config.conditions.forEach((cond, index) => {
                                const field = cond.field || 'property';
                                const op = cond.operator || 'equals';
                                const val = cond.value || '';
                                let condDesc = '';
                                if (op === 'is_set') condDesc = `${field} is set`;
                                else if (op === 'is_not_set') condDesc = `${field} is empty`;
                                else condDesc = `${field} ${op} "${val}"`;
                                
                                if (index > 0) {
                                    const logic = (cond.logic || 'AND').toUpperCase();
                                    textParts.push(` ${logic} ${condDesc}`);
                                } else {
                                    textParts.push(`If ${condDesc}`);
                                }
                            });
                            return textParts.join('');
                        }

                        const field = node.config.field;
                        const op = node.config.operator;
                        const val = node.config.value;
                        if (!field) return 'Configure conditional logic...';
                        
                        let desc = '';
                        if (op === 'is_set') desc = `${field} is set`;
                        else if (op === 'is_not_set') desc = `${field} is empty`;
                        else desc = `${field} ${op} "${val}"`;

                        if (node.config.enable_or && node.config.or_field) {
                            const orField = node.config.or_field;
                            const orOp = node.config.or_operator || 'equals';
                            const orVal = node.config.or_value || '';
                            let orDesc = '';
                            if (orOp === 'is_set') orDesc = `${orField} is set`;
                            else if (orOp === 'is_not_set') orDesc = `${orField} is empty`;
                            else orDesc = `${orField} ${orOp} "${orVal}"`;
                            return `If ${desc} OR ${orDesc}`;
                        }
                        return `If ${desc}`;
                    }
                    return 'Sequence Block';
                },

                getAutomationTriggerLabel() {
                    if (!this.activeFlowTarget || !this.activeFlowTarget.flow_data || !this.activeFlowTarget.flow_data.trigger) {
                        return 'Trigger: Subscriber Joins List';
                    }
                    const trigger = this.activeFlowTarget.flow_data.trigger;
                    if (trigger.any_list) {
                        return 'Subscriber Joins Any Mailing List';
                    }
                    const ids = trigger.list_ids || [];
                    if (ids.length === 0) {
                        return 'Trigger: Subscriber Joins List';
                    }
                    if (ids.length === 1) {
                        const list = this.lists.find(l => l.id == ids[0]);
                        return list ? `Subscriber Joins: "${list.name}"` : `Subscriber Joins List [ID: ${ids[0]}]`;
                    }
                    return `Subscriber Joins: ${ids.length} Selected Lists`;
                },

                getTriggerListFields() {
                    if (!this.activeFlowTarget || !this.activeFlowTarget.flow_data || !this.activeFlowTarget.flow_data.trigger) {
                        return [];
                    }
                    const trigger = this.activeFlowTarget.flow_data.trigger;
                    let targetLists = [];
                    if (trigger.any_list) {
                        targetLists = this.lists;
                    } else {
                        const ids = trigger.list_ids || [];
                        targetLists = this.lists.filter(l => ids.includes(l.id));
                    }
                    const fieldsMap = {};
                    targetLists.forEach(l => {
                        (l.custom_fields || []).forEach(f => {
                            fieldsMap[f.key] = f;
                        });
                    });
                    return Object.values(fieldsMap);
                },

                getSelectedAutomationNode() {
                    if (this.selectedAutomationNodeId === 'trigger' || this.selectedAutomationNodeId === null) return null;
                    const findInList = (list) => {
                        for (let n of list) {
                            if (n.id === this.selectedAutomationNodeId) return n;
                            if (n.type === 'condition') {
                                const found = findInList(n.true_nodes || []);
                                if (found) return found;
                                const foundElse = findInList(n.false_nodes || []);
                                if (foundElse) return foundElse;
                            }
                        }
                        return null;
                    };
                    return findInList(this.activeFlowTarget.flow_data.nodes);
                },

                async saveAutomationFlow() {
                    try {
                        const res = await fetch(`/api/automations/${this.activeFlowTarget.id}`, {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                name: this.activeFlowTarget.name,
                                description: this.activeFlowTarget.description,
                                flow_data: this.activeFlowTarget.flow_data,
                                is_active: this.activeFlowTarget.is_active
                            })
                        });
                        if (res.ok) {
                            this.showToast('Automation flow saved successfully');
                            await this.fetchAutomations();
                            this.switchTab('automations');
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to save flow', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async toggleFlowActiveStatus(flow) {
                    try {
                        const res = await fetch(`/api/automations/${flow.id}`, {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                is_active: !flow.is_active
                            })
                        });
                        if (res.ok) {
                            this.showToast(flow.is_active ? 'Automation flow deactivated' : 'Automation flow activated');
                            await this.fetchAutomations();
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async deleteAutomationFlow(id) {
                    if (!await this.askConfirm('Are you sure you want to delete this automation flow? All subscriber states and logs will be permanently deleted.', 'Delete Automation Flow', true)) return;
                    try {
                        const res = await fetch(`/api/automations/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Automation flow deleted');
                            await this.fetchAutomations();
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async openAutomationLogs(flow) {
                    this.activeFlowTarget = flow;
                    this.activeAutomationLogs = [];
                    this.modals.automationLogs = true;
                    this.refreshIcons();
                    try {
                        const res = await fetch(`/api/automations/${flow.id}/logs`, { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.activeAutomationLogs = await res.json();
                        }
                    } catch(e) {
                        this.showToast('Failed to load logs', 'error');
                    }
                },
                
                async fetchGlobalSettings() {
                    try {
                        const res = await fetch('/api/tenants/global-settings', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            const data = await res.json();
                            if (data) this.globalSettings = data;
                        }
                    } catch(e) {}
                },
                
                toggleOidcSetting() {
                    this.globalSettings.oidc_enabled = !this.globalSettings.oidc_enabled;
                    if (!this.globalSettings.oidc_enabled && !this.globalSettings.local_login_enabled) {
                        this.globalSettings.local_login_enabled = true;
                        this.showToast('At least one authentication method must be enabled. Local Auth remains on.', 'warning');
                    }
                },
                
                toggleLocalLoginSetting() {
                    this.globalSettings.local_login_enabled = !this.globalSettings.local_login_enabled;
                    if (!this.globalSettings.local_login_enabled && !this.globalSettings.oidc_enabled) {
                        this.globalSettings.oidc_enabled = true;
                        this.showToast('At least one authentication method must be enabled. OIDC Auth remains on.', 'warning');
                    }
                },

                async saveGlobalSettings() {
                    try {
                        const res = await fetch('/api/tenants/global-settings', {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.globalSettings)
                        });
                        if (res.ok) {
                            this.showToast('Global settings updated');
                            await this.fetchGlobalSettings();
                            await this.fetchUpdateStatus();
                        } else {
                            const err = await res.json();
                            let msg = 'Failed to save settings';
                            if (err.detail) {
                                if (typeof err.detail === 'string') {
                                    msg = err.detail;
                                } else if (Array.isArray(err.detail)) {
                                    msg = err.detail.map(d => `${d.loc.join('.')}: ${d.msg}`).join(', ');
                                } else if (typeof err.detail === 'object') {
                                    msg = JSON.stringify(err.detail);
                                }
                            }
                            this.showToast(msg, 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async fetchBackups() {
                    if (this.user.role !== 'super_admin') return;
                    try {
                        const res = await fetch('/api/admin/backups', {
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.backups = await res.json();
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },



                async fetchSystemStats() {
                    if (this.user.role !== 'super_admin') return;
                    try {
                        const res = await fetch('/api/admin/backups/system-stats', {
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.systemStats = await res.json();
                        }
                    } catch(e) {}
                },

                async fetchDeliveryDiagnostics() {
                    try {
                        const res = await fetch('/api/tenants/my/delivery-diagnostics', {
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.deliveryDiagnostics = await res.json();
                        }
                    } catch(e) {}
                },

                async clearFailedLogs() {
                    if (!await this.askConfirm("Are you sure you want to clear the failed email diagnostics log?", "Clear Failure Log", true)) return;
                    try {
                        const res = await fetch('/api/tenants/my/clear-failed-logs', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Failed email diagnostics log cleared');
                            this.fetchDeliveryDiagnostics();
                        } else {
                            const data = await res.json();
                            this.showToast(data.detail || 'Failed to clear log', 'error');
                        }
                    } catch(e) {
                        this.showToast('Error clearing failed log', 'error');
                    }
                },

                async retryFailedLogs() {
                    if (!await this.askConfirm("Requeue all retryable failed emails for immediate delivery? Suppressed, hard-bounced, unsubscribed, and cancelled items will be skipped automatically.", "Retry Failed Emails")) return;
                    this.retryingFailedLogs = true;
                    try {
                        const res = await fetch('/api/tenants/my/retry-failed-logs', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        const data = await res.json();
                        if (res.ok) {
                            this.showToast(data.detail || 'Failed emails requeued for retry', data.retried === 0 ? 'warning' : 'success');
                            await this.fetchDeliveryDiagnostics();
                            await this.fetchOutboxQueue();
                            this.refreshIcons();
                        } else {
                            this.showToast(data.detail || 'Failed to retry failed emails', 'error');
                        }
                    } catch(e) {
                        this.showToast('Error retrying failed emails', 'error');
                    } finally {
                        this.retryingFailedLogs = false;
                    }
                },

                formatBytes(bytes) {
                    if (!bytes) return '0 B';
                    const k = 1024;
                    const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
                    const i = Math.floor(Math.log(bytes) / Math.log(k));
                    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
                },

                async createBackup() {
                    try {
                        const res = await fetch('/api/admin/backups/create', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.backups = data.backups;
                            this.showToast('Database snapshot generated successfully');
                            this.refreshIcons();
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed to create backup');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async restoreBackup(filename) {
                    if (!await this.askConfirm('Are you absolutely sure you want to restore the system database from: ' + filename + '?\n\nWARNING: THIS WILL COMPLETELY OVERWRITE ALL DATA IN THE SYSTEM. This cannot be undone!', 'Restore Backup', true)) {
                        return;
                    }
                    try {
                        const res = await fetch('/api/admin/backups/restore-local?filename=' + encodeURIComponent(filename), {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Restore initiated. Server is restarting to apply changes...', 'info');
                            setTimeout(() => {
                                let pollCount = 0;
                                const interval = setInterval(async () => {
                                    pollCount++;
                                    if (pollCount > 30) {
                                        clearInterval(interval);
                                        window.location.reload();
                                        return;
                                    }
                                    try {
                                        const ping = await fetch('/api/auth/setup/status');
                                        if (ping.ok) {
                                            clearInterval(interval);
                                            window.location.reload();
                                        }
                                    } catch(e) {}
                                }, 2000);
                            }, 3000);
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed to restore backup');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async deleteBackup(filename) {
                    if (!await this.askConfirm('Are you sure you want to delete the backup snapshot ' + filename + '?', 'Delete Backup Snapshot', true)) {
                        return;
                    }
                    try {
                        const res = await fetch('/api/admin/backups/' + encodeURIComponent(filename), {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.backups = data.backups;
                            this.showToast('Backup snapshot deleted');
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },

                async uploadBackupRestoreFile(event) {
                    const file = event.target.files[0];
                    if (!file) return;
                    
                    if (!await this.askConfirm('Are you absolutely sure you want to upload and restore this backup ZIP archive?\n\nWARNING: THIS WILL COMPLETELY OVERWRITE ALL EXISTING DATA IN THE SYSTEM!', 'Upload & Restore Backup', true)) {
                        event.target.value = '';
                        return;
                    }
                    
                    const formData = new FormData();
                    formData.append('file', file);
                    
                    try {
                        this.showToast('Uploading system snapshot...', 'info');
                        const res = await fetch('/api/admin/backups/restore', {
                            method: 'POST',
                            headers: this.getAuthHeaders(false),
                            body: formData
                        });
                        if (res.ok) {
                            this.showToast('Restore initiated. Server is restarting to apply changes...', 'info');
                            setTimeout(() => {
                                let pollCount = 0;
                                const interval = setInterval(async () => {
                                    pollCount++;
                                    if (pollCount > 30) {
                                        clearInterval(interval);
                                        window.location.reload();
                                        return;
                                    }
                                    try {
                                        const ping = await fetch('/api/auth/setup/status');
                                        if (ping.ok) {
                                            clearInterval(interval);
                                            window.location.reload();
                                        }
                                    } catch(e) {}
                                }, 2000);
                            }, 3000);
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Restore failed');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    } finally {
                        event.target.value = '';
                    }
                },
                
                async fetchUpdateStatus() {
                    if (this.user.role !== 'super_admin') return;
                    try {
                        const res = await fetch('/api/admin/update/status', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.updateStatus = await res.json();
                        }
                    } catch(e) {}
                },
                
                async checkUpdates() {
                    this.updateChecking = true;
                    try {
                        const res = await fetch('/api/admin/update/check', { method: 'POST', headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.updateStatus = await res.json();
                            this.showToast(this.updateStatus.update_available ? 'An update is available!' : 'Your system is up to date.');
                        }
                    } catch(e) {
                        this.showToast('Failed to check for updates', 'error');
                    } finally {
                        this.updateChecking = false;
                    }
                },
                
                async installUpdate() {
                    if (this.updateStatus.is_docker) {
                        this.showToast('Docker installs update by pulling the latest image: docker compose pull && docker compose up -d', 'info');
                        return;
                    }
                    let warn = 'Are you sure you want to install this update?';
                    if (!this.updateStatus.is_systemd) {
                        warn += '\n\n⚠️ WARNING: PolyPress is not running under systemd. The server will shutdown to update, but will NOT restart automatically. You will need to start the process manually.';
                    } else {
                        warn += '\n\nThe server will restart automatically to apply updates.';
                    }
                    if (!await this.askConfirm(warn, 'Install Update', true)) return;
                    
                    this.updateInstalling = true;
                    try {
                        const res = await fetch('/api/admin/update/install', { method: 'POST', headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.showToast('Update started. Server is restarting...', 'success');
                            setTimeout(() => window.location.reload(), 6000);
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Install failed');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                        this.updateInstalling = false;
                    }
                },
                
                async forceBetaUpdate() {
                    if (this.updateStatus.is_docker) {
                        this.showToast('Docker installs update by pulling the latest image: docker compose pull && docker compose up -d', 'info');
                        return;
                    }
                    let warn = 'Are you sure you want to force-pull the latest commit from the active branch?';
                    if (!this.updateStatus.is_systemd) {
                        warn += '\n\n⚠️ WARNING: PolyPress is not running under systemd. The server will shutdown, but will NOT restart automatically.';
                    } else {
                        warn += '\n\nThe server will restart automatically.';
                    }
                    if (!await this.askConfirm(warn, 'Force Beta Update', true)) return;
                    
                    this.updateInstalling = true;
                    try {
                        const res = await fetch('/api/admin/update/force-beta', { method: 'POST', headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.showToast('Force pull initiated. Server is restarting...', 'success');
                            setTimeout(() => window.location.reload(), 6000);
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Force pull failed');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                        this.updateInstalling = false;
                    }
                },

                async submitSchemaBypass() {
                    if (!this.schemaBypassForm.email || !this.schemaBypassForm.password) {
                        this.showToast('Please fill out all fields', 'error');
                        return;
                    }
                    this.schemaBypassing = true;
                    try {
                        const res = await fetch('/api/admin/update/bypass-schema-check', {
                            method: 'POST',
                            headers: { 'Content-Type': 'application/json' },
                            body: JSON.stringify(this.schemaBypassForm)
                        });
                        if (res.ok) {
                            this.showToast('Bypass successful. Server is restarting...', 'success');
                            setTimeout(() => window.location.reload(), 5000);
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Authentication failed');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    } finally {
                        this.schemaBypassing = false;
                    }
                },
                
                generateBackupToken() {
                    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
                    const bytes = new Uint8Array(32);
                    (window.crypto || crypto).getRandomValues(bytes);
                    let token = 'pp_backup_';
                    for (let i = 0; i < bytes.length; i++) {
                        token += chars.charAt(bytes[i] % chars.length);
                    }
                    this.globalSettings.backup_token = token;
                },
                
                async saveTenantSettings() {
                    try {
                        if (this.tenant.direct_send) {
                            this.tenant.bounce_provider = 'imap';
                        }
                        const res = await fetch('/api/tenants/my', {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.tenant)
                        });
                        if (res.ok) {
                            this.showToast('Settings saved successfully');
                            await this.fetchTenant();
                        } else {
                            const err = await res.json().catch(() => ({}));
                            throw new Error(err.detail || 'Save error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async fetchSuppressions() {
                    try {
                        const params = new URLSearchParams();
                        if (this.suppressionSearch) params.set('search', this.suppressionSearch);
                        if (this.suppressionReasonFilter) params.set('reason', this.suppressionReasonFilter);
                        const qs = params.toString();
                        const res = await fetch('/api/tenants/my/suppressions' + (qs ? '?' + qs : ''), { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            const data = await res.json();
                            this.suppressions = data.suppressions || [];
                            this.suppressionsTotal = data.total || 0;
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },

                async addSuppressionEntry() {
                    if (!this.newSuppression.email || !this.newSuppression.email.includes('@')) {
                        this.showToast('Valid email address required', 'error');
                        return;
                    }
                    try {
                        const res = await fetch('/api/tenants/my/suppressions', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.newSuppression)
                        });
                        if (res.ok) {
                            this.newSuppression = { email: '', reason: 'manual', details: '' };
                            this.showToast('Email added to tenant suppression list');
                            await this.fetchSuppressions();
                        } else {
                            const err = await res.json().catch(() => ({}));
                            this.showToast(err.detail || 'Failed to add suppression', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async deleteSuppressionEntry(id) {
                    if (!await this.askConfirm('Remove this email from the tenant global suppression list? Note: hard-bounced or complained addresses may fail again if re-mailed.', 'Remove Suppression Entry', true)) return;
                    try {
                        const res = await fetch(`/api/tenants/my/suppressions/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Suppression entry removed');
                            await this.fetchSuppressions();
                        }
                    } catch(e) {}
                },

                async rotateWebhookToken() {
                    try {
                        const res = await fetch('/api/tenants/my/rotate-webhook-token', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.tenant.bounce_webhook_token = data.bounce_webhook_token;
                            this.showToast('Bounce webhook token rotated successfully');
                        } else {
                            throw new Error('Failed to rotate token');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async generateTenantDkimKeys() {
                    try {
                        const res = await fetch('/api/tenants/my/dkim', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.tenant.dkim_public_key = data.dkim_public_key;
                            this.showToast('DKIM keys generated');
                        }
                    } catch(e) {}
                },
                
                switchTab(tab, skipDashboardLoad = false) {
                    this.mobileSidebarOpen = false;
                    if (this.diagnosticsIntervalId) {
                        clearInterval(this.diagnosticsIntervalId);
                        this.diagnosticsIntervalId = null;
                    }
                    if (tab !== 'editor') {
                        this.isEditingOptIn = false;
                        this.isEditingFooter = false;
                    }
                    if (tab !== 'reports') {
                        const canvas = document.getElementById('reportsChart');
                        if (canvas && typeof Chart !== 'undefined') {
                            const existingChart = Chart.getChart(canvas);
                            if (existingChart) {
                                try {
                                    existingChart.stop();
                                    existingChart.destroy();
                                } catch(e) {}
                            }
                        }
                        if (this.reportsChart) {
                            try {
                                this.reportsChart.stop();
                                this.reportsChart.destroy();
                            } catch(e) {}
                            this.reportsChart = null;
                        }
                        if (this.reportsChartTimeoutId) {
                            clearTimeout(this.reportsChartTimeoutId);
                            this.reportsChartTimeoutId = null;
                        }
                    }
                    
                    if (tab !== 'dashboard') {
                        const canvas = document.getElementById('dashboardChart');
                        if (canvas && typeof Chart !== 'undefined') {
                            const existingChart = Chart.getChart(canvas);
                            if (existingChart) {
                                try {
                                    existingChart.stop();
                                    existingChart.destroy();
                                } catch(e) {}
                            }
                        }
                        if (this.dashboardChart) {
                            try {
                                this.dashboardChart.stop();
                                this.dashboardChart.destroy();
                            } catch(e) {}
                            this.dashboardChart = null;
                        }
                        if (this.chartTimeoutId) {
                            clearTimeout(this.chartTimeoutId);
                            this.chartTimeoutId = null;
                        }
                    }
                    
                    this.activeTab = tab;
                    this.refreshIcons();
                    
                    if (tab === 'dashboard' && !skipDashboardLoad) {
                        this.loadDashboardMetrics();
                    } else if (tab === 'settings') {
                        if (!this.detectedPublicIp) this.fetchDetectedIp();
                        this.fetchOutboxQueue();
                        this.fetchDeveloperConsole();
                        this.fetchSuppressions();
                        this.runDnsDiagnostics();
                        this.fetchDeliveryDiagnostics();
                        this.diagnosticsIntervalId = setInterval(() => {
                            if (this.activeTab === 'settings') {
                                this.fetchDeliveryDiagnostics();
                            } else {
                                clearInterval(this.diagnosticsIntervalId);
                                this.diagnosticsIntervalId = null;
                            }
                        }, 5000);
                    } else if (tab === 'admin') {
                        if (!this.detectedPublicIp) this.fetchDetectedIp();
                        this.fetchTenants();
                        this.fetchGlobalSettings();
                        this.fetchSslStatus();
                        this.fetchBackups();
                        this.fetchUpdateStatus();
                        this.fetchSystemStats();
                    } else if (tab === 'users') {
                        this.fetchUsers();
                    } else if (tab === 'reports') {
                        this.fetchReportData();
                        this.loadReportSettings();
                    }
                },

                // Helper to format date in timezone
                formatReportDateTime(dateStr) {
                    if (!dateStr) return '';
                    const d = new Date(dateStr + (dateStr.endsWith('Z') ? '' : 'Z'));
                    const tz = this.reportsTimezone;
                    if (tz === 'local') {
                        return d.toLocaleString();
                    }
                    return d.toLocaleString('en-US', { timeZone: tz });
                },

                // Helper to pad metrics with zeros and convert UTC to timezone
                preparePaddedHistory(historyData, days, tz, endingDate = null) {
                    const resultPoints = [];
                    const referenceDate = endingDate ? new Date(endingDate) : new Date();
                    if (endingDate) {
                        referenceDate.setHours(23, 59, 59, 999);
                    }
                    
                    const firstRecordDate = historyData.length > 0 ? new Date(historyData[0].recorded_at + 'Z') : null;
                    
                    if (days === 1) {
                        // Hourly points for the last 24 hours
                        const hourlyPoints = [];
                        for (let i = 23; i >= 0; i--) {
                            const d = new Date(referenceDate.getTime() - i * 60 * 60 * 1000);
                            const label = d.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', hour12: true, timeZone: tz === 'local' ? undefined : tz });
                            
                            const hourRecords = historyData.filter(r => {
                                const recDate = new Date(r.recorded_at + 'Z');
                                return Math.abs(recDate.getTime() - d.getTime()) <= 30 * 60 * 1000;
                            });
                            
                            hourlyPoints.push({
                                label: label,
                                records: hourRecords,
                                rawDate: d
                            });
                        }
                        
                        let lastSubs = 0;
                        let lastSent = null, lastOpens = null, lastClicks = null, lastBounces = null;
                        
                        for (let pt of hourlyPoints) {
                            const isBeforeFirstRecord = firstRecordDate && pt.rawDate < firstRecordDate;
                            
                            if (pt.records.length > 0) {
                                pt.records.sort((a, b) => new Date(a.recorded_at) - new Date(b.recorded_at));
                                const latest = pt.records[pt.records.length - 1];
                                
                                if (lastSent === null) {
                                    lastSubs = latest.subscriber_count;
                                    lastSent = latest.emails_sent;
                                    lastOpens = latest.email_opens;
                                    lastClicks = latest.link_clicks;
                                    lastBounces = latest.bounces;
                                }
                                
                                const sentDiff = Math.max(0, latest.emails_sent - lastSent);
                                const opensDiff = Math.max(0, latest.email_opens - lastOpens);
                                const clicksDiff = Math.max(0, latest.link_clicks - lastClicks);
                                const bouncesDiff = Math.max(0, latest.bounces - lastBounces);
                                
                                resultPoints.push({
                                    date: pt.label,
                                    subscriber_count: latest.subscriber_count,
                                    emails_sent: sentDiff,
                                    email_opens: opensDiff,
                                    link_clicks: clicksDiff,
                                    bounces: bouncesDiff,
                                    recorded_at: latest.recorded_at
                                });
                                
                                lastSubs = latest.subscriber_count;
                                lastSent = latest.emails_sent;
                                lastOpens = latest.email_opens;
                                lastClicks = latest.link_clicks;
                                lastBounces = latest.bounces;
                            } else {
                                if (isBeforeFirstRecord) {
                                    resultPoints.push({
                                        date: pt.label,
                                        subscriber_count: 0,
                                        emails_sent: 0,
                                        email_opens: 0,
                                        link_clicks: 0,
                                        bounces: 0,
                                        recorded_at: pt.rawDate.toISOString()
                                    });
                                } else {
                                    resultPoints.push({
                                        date: pt.label,
                                        subscriber_count: lastSubs,
                                        emails_sent: 0,
                                        email_opens: 0,
                                        link_clicks: 0,
                                        bounces: 0,
                                        recorded_at: pt.rawDate.toISOString()
                                    });
                                }
                            }
                        }
                    } else {
                        // Daily points for X days
                        const dailyPoints = [];
                        for (let i = days - 1; i >= 0; i--) {
                            const d = new Date(referenceDate.getTime() - i * 24 * 60 * 60 * 1000);
                            const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: tz === 'local' ? undefined : tz });
                            
                            const dayRecords = historyData.filter(r => {
                                const recDate = new Date(r.recorded_at + 'Z');
                                const recLabel = recDate.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: tz === 'local' ? undefined : tz });
                                return recLabel === label;
                            });
                            
                            dailyPoints.push({
                                label: label,
                                records: dayRecords,
                                rawDate: d
                            });
                        }
                        
                        let lastSubs = 0;
                        let lastSent = null, lastOpens = null, lastClicks = null, lastBounces = null;
                        
                        for (let pt of dailyPoints) {
                            const isBeforeFirstRecord = firstRecordDate && pt.rawDate < firstRecordDate;
                            
                            if (pt.records.length > 0) {
                                pt.records.sort((a, b) => new Date(a.recorded_at) - new Date(b.recorded_at));
                                const latest = pt.records[pt.records.length - 1];
                                
                                if (lastSent === null) {
                                    lastSubs = latest.subscriber_count;
                                    lastSent = latest.emails_sent;
                                    lastOpens = latest.email_opens;
                                    lastClicks = latest.link_clicks;
                                    lastBounces = latest.bounces;
                                }
                                
                                const sentDiff = Math.max(0, latest.emails_sent - lastSent);
                                const opensDiff = Math.max(0, latest.email_opens - lastOpens);
                                const clicksDiff = Math.max(0, latest.link_clicks - lastClicks);
                                const bouncesDiff = Math.max(0, latest.bounces - lastBounces);
                                
                                resultPoints.push({
                                    date: pt.label,
                                    subscriber_count: latest.subscriber_count,
                                    emails_sent: sentDiff,
                                    email_opens: opensDiff,
                                    link_clicks: clicksDiff,
                                    bounces: bouncesDiff,
                                    recorded_at: latest.recorded_at
                                });
                                
                                lastSubs = latest.subscriber_count;
                                lastSent = latest.emails_sent;
                                lastOpens = latest.email_opens;
                                lastClicks = latest.link_clicks;
                                lastBounces = latest.bounces;
                            } else {
                                if (isBeforeFirstRecord) {
                                    resultPoints.push({
                                        date: pt.label,
                                        subscriber_count: 0,
                                        emails_sent: 0,
                                        email_opens: 0,
                                        link_clicks: 0,
                                        bounces: 0,
                                        recorded_at: pt.rawDate.toISOString()
                                    });
                                } else {
                                    resultPoints.push({
                                        date: pt.label,
                                        subscriber_count: lastSubs,
                                        emails_sent: 0,
                                        email_opens: 0,
                                        link_clicks: 0,
                                        bounces: 0,
                                        recorded_at: pt.rawDate.toISOString()
                                    });
                                }
                            }
                        }
                    }
                    if (historyData.length > 0) {
                        let firstActiveIdx = -1;
                        let lastActiveIdx = -1;
                        
                        const activeLabels = new Set(historyData.map(r => {
                            const recDate = new Date(r.recorded_at + 'Z');
                            if (days === 1) {
                                return recDate.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', hour12: true, timeZone: tz === 'local' ? undefined : tz });
                            } else {
                                return recDate.toLocaleDateString('en-US', { month: 'short', day: 'numeric', timeZone: tz === 'local' ? undefined : tz });
                            }
                        }));
                        
                        for (let i = 0; i < resultPoints.length; i++) {
                            if (activeLabels.has(resultPoints[i].date)) {
                                if (firstActiveIdx === -1) {
                                    firstActiveIdx = i;
                                }
                                lastActiveIdx = i;
                            }
                        }
                        
                        if (firstActiveIdx !== -1 && lastActiveIdx !== -1) {
                            return resultPoints.slice(firstActiveIdx, lastActiveIdx + 1);
                        }
                    }
                    return resultPoints;
                },

                // Dashboard Metrics calculator
                async loadDashboardMetrics() {
                    if (this._dashboardInFlight) {
                        return this._dashboardInFlight;
                    }
                    this.loadingDashboardStats = true;
                    const run = (async () => {
                        try {
                            const daysToFetch = this.dashboardPeriod * 2;
                            const startDateStr = new Date(Date.now() - (daysToFetch * 24 * 60 * 60 * 1000)).toISOString().split('T')[0];

                            const [summaryRes, historyRes] = await Promise.all([
                                fetch('/api/reports/dashboard-summary', { headers: this.getAuthHeaders() }),
                                fetch(`/api/reports/history?start_date=${startDateStr}`, { headers: this.getAuthHeaders() }),
                            ]);

                            const summary = summaryRes.ok ? await summaryRes.json() : {};
                            const rawHistory = historyRes.ok ? await historyRes.json() : [];
                            const historyData = Array.isArray(rawHistory) ? rawHistory : [];

                            this.stats.totalSubscribers = summary.active_subscribers ?? summary.total_subscribers ?? 0;

                            const now = new Date();
                            const periodMs = this.dashboardPeriod * 24 * 60 * 60 * 1000;
                            const currentStart = new Date(now.getTime() - periodMs);
                            const prevStart = new Date(now.getTime() - 2 * periodMs);

                            // 1. Total Subscribers (current vs previous final)
                            const currentPeriodRecs = historyData.filter(r => new Date(r.recorded_at + 'Z') >= currentStart);

                            let currentSubs = this.stats.totalSubscribers;
                            let prevSubs = 0;

                            const olderRecs = historyData.filter(r => new Date(r.recorded_at + 'Z') < currentStart);
                            if (olderRecs.length > 0) {
                                olderRecs.sort((a, b) => new Date(a.recorded_at + 'Z') - new Date(b.recorded_at + 'Z'));
                                prevSubs = olderRecs[olderRecs.length - 1].subscriber_count;
                            }
                            this.trends.subscribers.diff = currentSubs - prevSubs;

                            // 2. Campaigns Sent in current vs previous (include completed & flushing states)
                            const sourceCampaigns = (summary.campaigns_summary && summary.campaigns_summary.length > 0)
                                ? summary.campaigns_summary
                                : ((this.campaigns && this.campaigns.length > 0) ? this.campaigns : (summary.recent_campaigns || []));
                            const toUtcDate = (s) => s ? new Date(s.endsWith('Z') ? s : s + 'Z') : new Date(0);
                            const activeOrSentStatuses = ['sent', 'sending', 'completed', 'flushing'];
                            const currentCampaigns = sourceCampaigns.filter(c => activeOrSentStatuses.includes(c.status) && toUtcDate(c.created_at) >= currentStart);
                            const prevCampaigns = sourceCampaigns.filter(c => activeOrSentStatuses.includes(c.status) && toUtcDate(c.created_at) >= prevStart && toUtcDate(c.created_at) < currentStart);

                            this.trends.campaigns.diff = currentCampaigns.length - prevCampaigns.length;
                            this.stats.campaignsSent = currentCampaigns.length;

                            // 3. Open Rate and Bounce Rate averages for current period
                            let currentSent = currentCampaigns.reduce((sum, c) => sum + (c.sent_count || 0), 0);
                            let currentOpens = currentCampaigns.reduce((sum, c) => sum + (c.open_count || 0), 0);
                            let currentBounces = currentCampaigns.reduce((sum, c) => sum + (c.bounce_count || 0), 0);

                            this.stats.avgOpenRate = currentSent > 0 ? Math.round((currentOpens / currentSent) * 100) : 0;
                            this.stats.avgBounceRate = currentSent > 0 ? Math.round((currentBounces / currentSent) * 100) : 0;

                            // Previous period open/bounce averages
                            let prevSent = prevCampaigns.reduce((sum, c) => sum + (c.sent_count || 0), 0);
                            let prevOpens = prevCampaigns.reduce((sum, c) => sum + (c.open_count || 0), 0);
                            let prevBounces = prevCampaigns.reduce((sum, c) => sum + (c.bounce_count || 0), 0);

                            let prevOpenRate = prevSent > 0 ? Math.round((prevOpens / prevSent) * 100) : 0;
                            let prevBounceRate = prevSent > 0 ? Math.round((prevBounces / prevSent) * 100) : 0;

                            this.trends.openRate.diff = this.stats.avgOpenRate - prevOpenRate;
                            this.trends.bounceRate.diff = this.stats.avgBounceRate - prevBounceRate;

                            // Generate padded history for chart rendering
                            const chartPoints = this.preparePaddedHistory(currentPeriodRecs, this.dashboardPeriod, this.reportsTimezone);
                            this.renderMetricsChart(chartPoints);
                        } catch (e) {
                            console.error('Failed to load dashboard metrics:', e);
                        } finally {
                            this.loadingDashboardStats = false;
                            this._dashboardInFlight = null;
                        }
                    })();
                    this._dashboardInFlight = run;
                    return run;
                },
                
                renderMetricsChart(chartPoints) {
                    if (this.chartTimeoutId) {
                        clearTimeout(this.chartTimeoutId);
                        this.chartTimeoutId = null;
                    }
                    if (this.dashboardChart) {
                        try {
                            this.dashboardChart.stop();
                            this.dashboardChart.destroy();
                        } catch(e) {}
                        this.dashboardChart = null;
                    }
                    this.chartTimeoutId = setTimeout(() => {
                        this.chartTimeoutId = null;
                        if (this.activeTab !== 'dashboard' || typeof Chart === 'undefined') return;
                        const ctx = document.getElementById('dashboardChart');
                        if (!ctx || ctx.offsetParent === null) return;
                        
                        const labels = chartPoints.map(p => p.date);
                        const opensData = chartPoints.map(p => p.email_opens);
                        const clicksData = chartPoints.map(p => p.link_clicks);
                        
                        try {
                            this.dashboardChart = new Chart(ctx, {
                                type: 'line',
                                data: {
                                    labels: labels.length ? labels : ['No Data'],
                                    datasets: [
                                        {
                                            label: 'Email Opens',
                                            data: opensData.length ? opensData : [0],
                                            borderColor: '#10b981',
                                            backgroundColor: 'rgba(16, 185, 129, 0.1)',
                                            tension: 0.3,
                                            fill: true
                                        },
                                        {
                                            label: 'Link Clicks',
                                            data: clicksData.length ? clicksData : [0],
                                            borderColor: '#6366f1',
                                            backgroundColor: 'rgba(99, 102, 241, 0.1)',
                                            tension: 0.3,
                                            fill: true
                                        }
                                    ]
                                },
                                options: {
                                    responsive: true,
                                    maintainAspectRatio: false,
                                    animation: {
                                        duration: 1000,
                                        easing: 'easeOutQuart',
                                        delay: (context) => {
                                            if (context.type === 'data' && context.mode === 'default') {
                                                return context.dataIndex * 17;
                                            }
                                            return 0;
                                        }
                                    },
                                    plugins: {
                                        legend: {
                                            labels: { color: '#94a3b8' }
                                        }
                                    },
                                    scales: {
                                        y: {
                                            grid: { color: 'rgba(255, 255, 255, 0.05)' },
                                            ticks: { color: '#94a3b8' }
                                        },
                                        x: {
                                            grid: { color: 'rgba(255, 255, 255, 0.05)' },
                                            ticks: { color: '#94a3b8' }
                                        }
                                    }
                                }
                            });
                        } catch(e) {
                            console.error('Failed to create dashboard chart:', e);
                        }
                    }, 50);
                },
                
                openManageABVariantsModal() {
                    if (!this.editingCampaign) return;
                    if (!this.editingCampaign.ab_variants) {
                        this.editingCampaign.ab_variants = [];
                    }
                    this.modals.manageABVariants = true;
                    this.refreshIcons();
                },

                addABVariant() {
                    if (!this.editingCampaign) return;
                    if (!this.editingCampaign.ab_variants) {
                        this.editingCampaign.ab_variants = [];
                    }
                    const nextId = String.fromCharCode(65 + this.editingCampaign.ab_variants.length + 1); // 65 is A, so B, C, D...
                    this.editingCampaign.ab_variants.push({
                        id: nextId,
                        subject: '',
                        body_html: ''
                    });
                    this.refreshIcons();
                },

                removeABVariant(index) {
                    if (!this.editingCampaign || !this.editingCampaign.ab_variants) return;
                    this.editingCampaign.ab_variants.splice(index, 1);
                    // Re-calculate letters B, C, D...
                    this.editingCampaign.ab_variants.forEach((v, idx) => {
                        v.id = String.fromCharCode(65 + idx + 1);
                    });
                    this.refreshIcons();
                },
                
                // Create Campaign Actions
                openCreateCampaignModal() {
                    this.campaignForm = { name: '', subject: '', description: '', list_id: '', list_ids: [] };
                    this.modals.createCampaign = true;
                    this.refreshIcons();
                },
                
                openEditCampaignModal(campaign) {
                    this.campaignForm = {
                        id: campaign.id,
                        name: campaign.name,
                        subject: campaign.subject,
                        description: campaign.description || '',
                        list_id: campaign.list_id,
                        list_ids: campaign.list_ids ? [...campaign.list_ids] : (campaign.list_id ? [campaign.list_id] : [])
                    };
                    this.modals.createCampaign = true;
                    this.refreshIcons();
                },
                
                toggleCampaignFormList(id) {
                    if (!this.campaignForm.list_ids) {
                        this.campaignForm.list_ids = [];
                    }
                    const idx = this.campaignForm.list_ids.indexOf(id);
                    if (idx > -1) {
                        this.campaignForm.list_ids.splice(idx, 1);
                    } else {
                        this.campaignForm.list_ids.push(id);
                    }
                    if (this.campaignForm.list_ids.length > 0) {
                        this.campaignForm.list_id = this.campaignForm.list_ids[0];
                    } else {
                        this.campaignForm.list_id = '';
                    }
                },
                
                async submitCreateCampaign() {
                    try {
                        const isEdit = !!this.campaignForm.id;
                        const url = isEdit ? `/api/campaigns/${this.campaignForm.id}` : '/api/campaigns';
                        const method = isEdit ? 'PUT' : 'POST';
                        
                        const res = await fetch(url, {
                            method: method,
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.campaignForm)
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.modals.createCampaign = false;
                            await this.fetchCampaigns();
                            if (!isEdit) {
                                this.startVisualEditor(data);
                            } else {
                                this.showToast('Campaign settings updated successfully!');
                            }
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || `Failed to ${isEdit ? 'update' : 'create'} campaign`);
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async duplicateCampaign(id) {
                    try {
                        const res = await fetch(`/api/campaigns/${id}/duplicate`, {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Campaign duplicated successfully');
                            await this.fetchCampaigns();
                        }
                    } catch(e) {}
                },
                
                async deleteCampaign(id) {
                    if (!await this.askConfirm('Are you sure you want to delete this campaign permanently?', 'Delete Campaign', true)) return;
                    try {
                        const res = await fetch(`/api/campaigns/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Campaign deleted');
                            await this.fetchCampaigns();
                        }
                    } catch(e) {}
                },

                // List management
                openCreateListModal() {
                    this.listForm = { name: '', description: '' };
                    this.modals.createList = true;
                    this.refreshIcons();
                },
                
                async submitCreateList() {
                    try {
                        const res = await fetch('/api/lists', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.listForm)
                        });
                        if (res.ok) {
                            this.modals.createList = false;
                            this.showToast('Subscriber list created');
                            await this.fetchLists();
                        }
                    } catch(e) {}
                },
                
                async deleteList(id) {
                    if (!await this.askConfirm('Delete this subscriber list and all containing contacts permanently?', 'Delete Subscriber List', true)) return;
                    try {
                        const res = await fetch(`/api/lists/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Subscriber list deleted');
                            await this.fetchLists();
                            this.listSelected = null;
                        }
                    } catch(e) {}
                },

                // Schema control
                openEditListFieldsModal(list) {
                    this.fieldsListTarget = JSON.parse(JSON.stringify(list)); // deep clone
                    if (!this.fieldsListTarget.form_settings) {
                        this.fieldsListTarget.form_settings = { name_required: false };
                    }
                    this.newField = { label: '', key: '', required: false };
                    this.modals.editFields = true;
                    this.refreshIcons();
                },
                
                addCustomFieldToListSchema() {
                    const label = this.newField.label.trim();
                    const key = this.newField.key.trim().toLowerCase().replace(/[^a-z0-9_]/g, '');
                    if (!label || !key) return;
                    
                    if (!this.fieldsListTarget.custom_fields) {
                        this.fieldsListTarget.custom_fields = [];
                    }
                    
                    // Verify uniqueness
                    if (this.fieldsListTarget.custom_fields.find(f => f.key === key)) {
                        this.showToast('Key already exists', 'error');
                        return;
                    }
                    
                    this.fieldsListTarget.custom_fields.push({ key, label, type: 'text', required: !!this.newField.required });
                    this.newField = { label: '', key: '', required: false };
                    this.refreshIcons();
                },
                
                async saveCustomFieldsSchema() {
                    try {
                        const res = await fetch(`/api/lists/${this.fieldsListTarget.id}`, {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                name: this.fieldsListTarget.name,
                                description: this.fieldsListTarget.description,
                                custom_fields: this.fieldsListTarget.custom_fields,
                                form_settings: this.fieldsListTarget.form_settings
                            })
                        });
                        if (res.ok) {
                            this.showToast('Schema saved successfully');
                            this.modals.editFields = false;
                            await this.fetchLists();
                            const updatedList = this.lists.find(l => l.id === this.fieldsListTarget.id);
                            if (updatedList) {
                                this.fieldsListTarget = updatedList;
                                if (this.modals.embedCode) {
                                    this.updateEmbedCodeString();
                                }
                            }
                            if (this.listSelected === this.fieldsListTarget.id) {
                                // refresh open browser
                                this.browseListSubscribers(updatedList);
                            }
                        }
                    } catch(e) {}
                },

                // Contacts browser
                browseListSubscribers(list) {
                    this.listSelected = list.id;
                    this.listSelectedName = list.name;
                    this.listSelectedFields = list.custom_fields || [];
                    this.subscribersPage = 1;
                    this.subscribersSearch = '';
                    this.subscribersFilterStatus = '';
                    this.subscribersFilterEngagement = '';
                    this.subscribersFilterTag = '';
                    this.fetchSubscribers();
                },
                
                async fetchSubscribers() {
                    if (this.listSelected === null) return;
                    try {
                        let url = `/api/lists/${this.listSelected}/subscribers?page=${this.subscribersPage}&search=${encodeURIComponent(this.subscribersSearch)}`;
                        if (this.subscribersFilterStatus) url += `&status=${this.subscribersFilterStatus}`;
                        if (this.subscribersFilterEngagement) url += `&engagement=${this.subscribersFilterEngagement}`;
                        if (this.subscribersFilterTag) url += `&tag=${encodeURIComponent(this.subscribersFilterTag)}`;
                        
                        const res = await fetch(url, {
                            headers: this.getAuthHeaders()
                        });
                        if (!res.ok) return;
                        const data = await res.json();
                        this.subscribers = Array.isArray(data.subscribers) ? data.subscribers : [];
                        this.subscribersCount = Number(data.total || 0);
                        this.refreshIcons();
                    } catch(e) {}
                },
                
                openAddSubscriberModal() {
                    this.subscriberForm = { id: null, email: '', name: '', status: 'active', tags: '', custom_data: {} };
                    for (let f of this.listSelectedFields) {
                        this.subscriberForm.custom_data[f.key] = '';
                    }
                    this.modals.addSubscriber = true;
                    this.refreshIcons();
                },
                
                openEditSubscriberModal(s) {
                    this.subscriberForm = {
                        id: s.id,
                        email: s.email,
                        name: s.name,
                        status: s.status || 'active',
                        tags: s.tags ? s.tags.join(', ') : '',
                        custom_data: { ...s.custom_data }
                    };
                    for (let f of this.listSelectedFields) {
                        if (this.subscriberForm.custom_data[f.key] === undefined) {
                            this.subscriberForm.custom_data[f.key] = '';
                        }
                    }
                    this.modals.addSubscriber = true;
                    this.refreshIcons();
                },
                
                async submitAddSubscriber() {
                    try {
                        const tagsList = this.subscriberForm.tags ? this.subscriberForm.tags.split(',').map(t => t.trim()).filter(Boolean) : [];
                        const payload = {
                            email: this.subscriberForm.email,
                            name: this.subscriberForm.name,
                            status: this.subscriberForm.status,
                            tags: tagsList,
                            custom_data: this.subscriberForm.custom_data
                        };
                        const url = this.subscriberForm.id ? `/api/lists/${this.listSelected}/subscribers` : `/api/lists/${this.listSelected}/subscribers`;
                        const res = await fetch(url, {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(payload)
                        });
                        if (res.ok) {
                            this.modals.addSubscriber = false;
                            this.showToast(this.subscriberForm.id ? 'Contact updated' : 'Contact added');
                            await this.fetchSubscribers();
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async deleteSubscriber(subId) {
                    if (!await this.askConfirm('Remove this subscriber from the list?', 'Remove Contact', true)) return;
                    try {
                        const res = await fetch(`/api/lists/${this.listSelected}/subscribers/${subId}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Contact removed');
                            await this.fetchSubscribers();
                        }
                    } catch(e) {}
                },

                // Embed codes
                openEmbedCodeModal(list) {
                    this.fieldsListTarget = list;
                    this.embedCodeTag = 'Website Embed';
                    this.embedCodeTheme = 'dark';
                    this.embedPreviewHeight = 310;
                    this.embedOptions = {
                        width: '100%',
                        height: 'auto',
                        auto_resize: true,
                        accent: '#2563eb',
                        align: 'center',
                        card: true,
                        compact: false,
                        show_title: true,
                        title: '',
                        button_text: 'Subscribe',
                    };
                    this.updateEmbedCodeString();
                    this.modals.embedCode = true;
                    this.refreshIcons();
                },
                
                updateEmbedCodeString() {
                    const host = window.location.origin;
                    const opts = this.embedOptions || {};
                    const params = new URLSearchParams({
                        tag: this.embedCodeTag || 'Website Embed',
                        theme: this.embedCodeTheme || 'dark',
                        accent: opts.accent || '#2563eb',
                        align: opts.align || 'center',
                        card: opts.card !== false ? 'true' : 'false',
                        compact: opts.compact ? 'true' : 'false',
                        show_title: opts.show_title !== false ? 'true' : 'false',
                    });
                    if (opts.title && opts.title.trim()) params.set('title', opts.title.trim());
                    if (opts.button_text && opts.button_text.trim()) params.set('button_text', opts.button_text.trim());

                    const publicSrc = `${host}/api/embed/subscribe/${this.fieldsListTarget.id}?${params.toString()}`;
                    this.embedIframeSrc = `${publicSrc}&_t=${Date.now()}`;

                    const isTransparent = this.embedCodeTheme === 'transparent' || opts.card === false;
                    const bg = isTransparent ? 'transparent' : (this.embedCodeTheme === 'light' ? '#f8fafc' : '#0f172a');
                    const border = isTransparent ? 'none' : (this.embedCodeTheme === 'light' ? '1px solid #e2e8f0' : '1px solid rgba(255,255,255,0.08)');
                    const widthAttr = (opts.width || '100%').trim();
                    const frameId = `polypress-embed-${this.fieldsListTarget.id}`;

                    if (opts.auto_resize !== false) {
                        this.embedCodeString = `<iframe id="${frameId}" src="${publicSrc}" width="${widthAttr}" height="320" scrolling="no" style="border:${border}; border-radius:12px; background:${bg}; width:${widthAttr}; max-width:100%; overflow:hidden; display:block;" title="Newsletter Signup"></iframe>\n<script>\nwindow.addEventListener('message', function(e) {\n  if (e.origin !== '${host}') return;\n  var f = document.getElementById('${frameId}');\n  if (f && e.source === f.contentWindow && e.data && e.data.type === 'polypress-embed-resize' && e.data.height) {\n    f.style.height = e.data.height + 'px';\n    f.setAttribute('height', String(e.data.height));\n  }\n});\n<\/script>`;
                    } else {
                        const heightVal = (opts.height && opts.height !== 'auto' ? opts.height : '360px').trim();
                        const heightAttr = heightVal.replace(/px$/i, '');
                        this.embedCodeString = `<iframe src="${publicSrc}" width="${widthAttr}" height="${heightAttr}" style="border:${border}; border-radius:12px; background:${bg}; width:${widthAttr}; height:${heightVal}; max-width:100%; display:block;" title="Newsletter Signup"></iframe>`;
                    }
                },

                // CSV Database Importer
                 openCsvImportModal(list) {
                    this.csvListTarget = list;
                    this.csvFile = null;
                    this.csvHeaders = [];
                    this.csvDelimiter = ',';
                    this.csvMapping = { email: '', name: '', status: '', status_mappings: { active: '', unsubscribed: '', pending: '', bounced: '', spam: '' }, custom_fields: {} };
                    this.csvImportStep = 1;
                    this.modals.csvImport = true;
                    this.refreshIcons();
                },
                
                async handleCsvFileSelected(e) {
                    const file = e.target.files[0];
                    if (!file) return;
                    
                    this.csvFile = file;
                    
                    // Parse headers
                    const formData = new FormData();
                    formData.append('file', file);
                    
                    try {
                        const res = await fetch(`/api/lists/${this.csvListTarget.id}/parse-headers?delimiter=${encodeURIComponent(this.csvDelimiter)}`, {
                            method: 'POST',
                            headers: this.getAuthHeaders(false),
                            body: formData
                        });
                        
                        if (!res.ok) {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed parsing headers');
                        }
                        
                        const data = await res.json();
                        this.csvHeaders = data.headers;
                        
                        // Prefill matches if names align
                        this.csvHeaders.forEach(h => {
                            const lower = h.toLowerCase();
                            if (lower === 'email' || lower === 'email address' || lower === 'email_address') {
                                this.csvMapping.email = h;
                            }
                            if (lower === 'name' || lower === 'fullname' || lower === 'full name' || lower === 'contact name') {
                                this.csvMapping.name = h;
                            }
                            if (lower === 'status' || lower === 'state' || lower === 'active') {
                                this.csvMapping.status = h;
                            }
                            
                            // custom attributes
                            if (this.csvListTarget.custom_fields) {
                                this.csvListTarget.custom_fields.forEach(f => {
                                    if (lower === f.key.toLowerCase() || lower === f.label.toLowerCase()) {
                                        this.csvMapping.custom_fields[f.key] = h;
                                    }
                                });
                            }
                        });
                        
                        this.csvImportStep = 2;
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async submitCsvImport() {
                    if (!this.csvMapping.email) {
                        this.showToast('Please select the email column mapping', 'error');
                        return;
                    }
                    
                    this.csvImportStep = 3;
                    
                    const mappingPayload = {
                        email: this.csvMapping.email,
                        name: this.csvMapping.name,
                        status: this.csvMapping.status || '',
                        status_mappings: {},
                        custom_fields: this.csvMapping.custom_fields
                    };

                    if (this.csvMapping.status) {
                        const activeVal = this.csvMapping.status_mappings.active || "";
                        const unsubscribedVal = this.csvMapping.status_mappings.unsubscribed || "";
                        const pendingVal = this.csvMapping.status_mappings.pending || "";
                        const bouncedVal = this.csvMapping.status_mappings.bounced || "";
                        const spamVal = this.csvMapping.status_mappings.spam || "";
                        if (activeVal) {
                            activeVal.split(',').forEach(v => {
                                if (v.trim()) mappingPayload.status_mappings[v.trim()] = 'active';
                            });
                        }
                        if (unsubscribedVal) {
                            unsubscribedVal.split(',').forEach(v => {
                                if (v.trim()) mappingPayload.status_mappings[v.trim()] = 'unsubscribed';
                            });
                        }
                        if (pendingVal) {
                            pendingVal.split(',').forEach(v => {
                                if (v.trim()) mappingPayload.status_mappings[v.trim()] = 'pending';
                            });
                        }
                        if (bouncedVal) {
                            bouncedVal.split(',').forEach(v => {
                                if (v.trim()) mappingPayload.status_mappings[v.trim()] = 'bounced';
                            });
                        }
                        if (spamVal) {
                            spamVal.split(',').forEach(v => {
                                if (v.trim()) mappingPayload.status_mappings[v.trim()] = 'spam';
                            });
                        }
                    }

                    const formData = new FormData();
                    formData.append('file', this.csvFile);
                    formData.append('mapping', JSON.stringify(mappingPayload));
                    formData.append('delimiter', this.csvDelimiter);
                    
                    try {
                        const res = await fetch(`/api/lists/${this.csvListTarget.id}/import`, {
                            method: 'POST',
                            headers: this.getAuthHeaders(false),
                            body: formData
                        });
                        
                        if (!res.ok) throw new Error('Import execution failed');
                        
                        const data = await res.json();
                        const supMsg = data.suppressed ? ` Suppressed: ${data.suppressed}` : '';
                        this.showToast(`Import finished! Added/updated: ${data.imported}. Skipped: ${data.skipped}.${supMsg}`);
                        this.modals.csvImport = false;
                        await this.fetchLists();
                        if (this.listSelected === this.csvListTarget.id) {
                            await this.fetchSubscribers();
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                        this.csvImportStep = 2;
                    }
                },

                async startVisualEditor(campaign) {
                    let fullCampaign = campaign;
                    if (campaign && campaign.id) {
                        try {
                            const res = await fetch(`/api/campaigns/${campaign.id}`, { headers: this.getAuthHeaders() });
                            if (res.ok) {
                                fullCampaign = await res.json();
                            }
                        } catch (e) {}
                    }
                    this.editingCampaign = fullCampaign;
                    this.editingCampaign.is_automation_template = (fullCampaign.status === 'automation');
                    if (!this.editingCampaign.send_order) {
                        this.editingCampaign.send_order = 'inherit';
                    }
                    if (!this.editingCampaign.target_rules) {
                        this.editingCampaign.target_rules = { tag: '', engagement: [], signup_after: '', signup_before: '', last_opened_days_under: '', last_opened_days_over: '', opens_count_over: '', opens_count_under: '', location_country: '' };
                    } else {
                        if (typeof this.editingCampaign.target_rules.engagement === 'string') {
                            const prev = this.editingCampaign.target_rules.engagement;
                            this.editingCampaign.target_rules.engagement = prev ? [parseInt(prev)] : [];
                        } else if (!this.editingCampaign.target_rules.engagement) {
                            this.editingCampaign.target_rules.engagement = [];
                        }
                    }
                    if (!this.editingCampaign.list_ids) {
                        this.editingCampaign.list_ids = this.editingCampaign.list_id ? [this.editingCampaign.list_id] : [];
                    }
                    if (this.editingCampaign.ab_testing_enabled === undefined) {
                        this.editingCampaign.ab_testing_enabled = false;
                    }
                    if (!this.editingCampaign.ab_variants) {
                        this.editingCampaign.ab_variants = [];
                    }
                    if (this.editingCampaign.ab_test_ratio === undefined) {
                        this.editingCampaign.ab_test_ratio = 0.2;
                    }
                    if (this.editingCampaign.ab_test_hours === undefined) {
                        this.editingCampaign.ab_test_hours = 24;
                    }
                    if (this.editingCampaign.ab_winner_criteria === undefined) {
                        this.editingCampaign.ab_winner_criteria = 'open_rate';
                    }
                    this.activeEditorVariantId = 'A';
                    this.targetingCollapsed = true;
                    this.selectedBlockIndex = null;
                    this.editorBlocks = this.editingCampaign.body_blocks || [];
                    this.switchTab('editor');
                },
                
                getEditorIsCustomHtml() {
                    if (this.isEditingOptIn) {
                        return !!this.tenant.double_opt_in_is_custom_html;
                    }
                    if (this.isEditingFooter) {
                        return !!this.tenant.email_footer_is_custom_html;
                    }
                    return this.editingCampaign ? !!this.editingCampaign.is_custom_html : false;
                },
                
                setEditorCustomHtmlMode(val) {
                    if (this.isEditingOptIn) {
                        this.tenant.double_opt_in_is_custom_html = val;
                        if (val && !this.tenant.double_opt_in_custom_html) {
                            this.tenant.double_opt_in_custom_html = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                        }
                    } else if (this.isEditingFooter) {
                        this.tenant.email_footer_is_custom_html = val;
                        if (val && !this.tenant.email_footer_custom_html) {
                            this.tenant.email_footer_custom_html = compileBlocksToHtml(this.editorBlocks, null, true);
                        }
                    } else if (this.editingCampaign) {
                        this.editingCampaign.is_custom_html = val;
                        if (val && !this.editingCampaign.custom_html) {
                            this.editingCampaign.custom_html = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                        }
                    }
                    this.refreshIcons();
                },
                
                getEditorCustomHtmlString() {
                    if (this.isEditingOptIn) {
                        return this.tenant.double_opt_in_custom_html || '';
                    }
                    if (this.isEditingFooter) {
                        return this.tenant.email_footer_custom_html || '';
                    }
                    if (this.editingCampaign && this.activeEditorVariantId && this.activeEditorVariantId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === this.activeEditorVariantId);
                        return variant ? (variant.body_html || '') : '';
                    }
                    return this.editingCampaign ? (this.editingCampaign.custom_html || '') : '';
                },
                
                updateEditorCustomHtmlString(val) {
                    if (this.isEditingOptIn) {
                        this.tenant.double_opt_in_custom_html = val;
                    } else if (this.isEditingFooter) {
                        this.tenant.email_footer_custom_html = val;
                    } else if (this.editingCampaign) {
                        if (this.activeEditorVariantId && this.activeEditorVariantId !== 'A') {
                            const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === this.activeEditorVariantId);
                            if (variant) variant.body_html = val;
                        } else {
                            this.editingCampaign.custom_html = val;
                        }
                    }
                },

                getActiveVariantSubject() {
                    if (this.isEditingOptIn) {
                        return this.optInSubject || '';
                    }
                    if (!this.editingCampaign) return '';
                    if (this.activeEditorVariantId && this.activeEditorVariantId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === this.activeEditorVariantId);
                        return variant ? (variant.subject || '') : '';
                    }
                    return this.editingCampaign.subject || '';
                },

                setActiveVariantSubject(val) {
                    if (this.isEditingOptIn) {
                        this.optInSubject = val;
                        return;
                    }
                    if (!this.editingCampaign) return;
                    if (this.activeEditorVariantId && this.activeEditorVariantId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === this.activeEditorVariantId);
                        if (variant) variant.subject = val;
                    } else {
                        this.editingCampaign.subject = val;
                    }
                },

                getActiveVariantPreheader() {
                    if (!this.editingCampaign) return '';
                    if (this.activeEditorVariantId && this.activeEditorVariantId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === this.activeEditorVariantId);
                        return variant ? (variant.preheader || '') : '';
                    }
                    return this.editingCampaign.preheader || '';
                },

                setActiveVariantPreheader(val) {
                    if (!this.editingCampaign) return;
                    if (this.activeEditorVariantId && this.activeEditorVariantId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === this.activeEditorVariantId);
                        if (variant) variant.preheader = val;
                    } else {
                        this.editingCampaign.preheader = val;
                    }
                },

                switchEditorVariant(variantId) {
                    if (!this.editingCampaign) return;
                    
                    // 1. Save current state to the active variant
                    const currentId = this.activeEditorVariantId || 'A';
                    let currentHtml = '';
                    if (this.editingCampaign.is_custom_html) {
                        currentHtml = this.editingCampaign.custom_html || '';
                    } else {
                        currentHtml = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                    }

                    if (currentId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === currentId);
                        if (variant) {
                            variant.body_blocks = JSON.parse(JSON.stringify(this.editorBlocks));
                            variant.body_html = currentHtml;
                        }
                    } else {
                        this.editingCampaign.body_blocks = JSON.parse(JSON.stringify(this.editorBlocks));
                        this.editingCampaign.body_html = currentHtml;
                    }

                    // 2. Load the target variant
                    this.activeEditorVariantId = variantId;
                    this.selectedBlockIndex = null;
                    if (variantId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === variantId);
                        if (variant) {
                            // If target variant has no blocks, copy Variant A's blocks as starter template!
                            if (!variant.body_blocks || variant.body_blocks.length === 0) {
                                variant.body_blocks = JSON.parse(JSON.stringify(this.editingCampaign.body_blocks || []));
                            }
                            this.editorBlocks = variant.body_blocks;
                        } else {
                            this.editorBlocks = [];
                        }
                    } else {
                        this.editorBlocks = this.editingCampaign.body_blocks || [];
                    }

                    this.reRenderCanvas();
                    this.refreshIcons();
                },
                
                toggleEditingCampaignList(id) {
                    if (!this.editingCampaign.list_ids) {
                        this.editingCampaign.list_ids = [];
                    }
                    const idx = this.editingCampaign.list_ids.indexOf(id);
                    if (idx > -1) {
                        this.editingCampaign.list_ids.splice(idx, 1);
                    } else {
                        this.editingCampaign.list_ids.push(id);
                    }
                    if (this.editingCampaign.list_ids.length > 0) {
                        this.editingCampaign.list_id = this.editingCampaign.list_ids[0];
                    } else {
                        this.editingCampaign.list_id = '';
                    }
                },
                
                toggleTargetingRulesCollapse() {
                    this.targetingCollapsed = !this.targetingCollapsed;
                    this.refreshIcons();
                },
                
                getActiveListFields() {
                    const l = this.lists.find(x => x.id === this.editingCampaign.list_id);
                    return l ? (l.custom_fields || []) : [];
                },
                
                addEditorBlock(type) {
                    let block = { type };
                    if (type === 'heading') {
                        block = { type, text: 'Heading Text', align: 'center', color: '#1e293b', size: '28px', padding: '12px 0px' };
                    } else if (type === 'paragraph') {
                        block = { type, text: 'Write your content body here. Double curly tags like {{name}} will auto-inject values.', align: 'left', color: '#334155', size: '16px', padding: '10px 0px' };
                    } else if (type === 'button') {
                        block = { type, text: 'Click Link', url: 'https://example.com', align: 'center', bg_color: '#6366f1', text_color: '#ffffff', padding: '12px 24px', border_radius: '6px' };
                    } else if (type === 'image') {
                        block = { type, url: 'https://picsum.photos/600/300', alt: 'Marketing Banner', link_url: '', border_radius: '0px' };
                    } else if (type === 'divider') {
                        block = { type, color: '#e2e8f0', height: '2px', padding: '20px 0px' };
                    } else if (type === 'spacer') {
                        block = { type, height: '25px' };
                    } else if (type === 'columns') {
                        block = { 
                            type, 
                            layout: '50-50', 
                            gap: '20px',
                            left: { type: 'paragraph', text: 'Left Content', align: 'left', color: '#334155', size: '15px', url: '', alt: '', link_url: '', border_radius: '4px' },
                            right: { type: 'paragraph', text: 'Right Content', align: 'left', color: '#334155', size: '15px', url: '', alt: '', link_url: '', border_radius: '4px' }
                        };
                    } else if (type === 'conditional') {
                        block = { 
                            type, 
                            condition: "tag contains 'VIP'", 
                            text: 'This text is only visible if the condition matches.', 
                            align: 'left', 
                            color: '#6366f1', 
                            size: '15px', 
                            padding: '10px 0px',
                            innerBlock: {
                                type: 'paragraph',
                                text: 'This text is only visible if the condition matches.',
                                align: 'left',
                                color: '#6366f1',
                                size: '15px',
                                padding: '10px 0px'
                            }
                        };
                    }
                    
                    this.editorBlocks.push(block);
                    this.selectedBlockIndex = this.editorBlocks.length - 1;
                    this.reRenderCanvas();
                },
                
                setConditionalInnerBlockType(innerType) {
                    if (this.selectedBlockIndex === null) return;
                    const block = this.editorBlocks[this.selectedBlockIndex];
                    if (block.type !== 'conditional') return;
                    
                    let innerBlock = { type: innerType };
                    if (innerType === 'paragraph') {
                        innerBlock = { type: innerType, text: block.text || 'Write your content body here.', align: 'left', color: '#334155', size: '16px', padding: '10px 0px' };
                    } else if (innerType === 'heading') {
                        innerBlock = { type: innerType, text: 'Heading Text', align: 'center', color: '#1e293b', size: '28px', padding: '12px 0px' };
                    } else if (innerType === 'button') {
                        innerBlock = { type: innerType, text: 'Click Link', url: 'https://example.com', align: 'center', bg_color: '#6366f1', text_color: '#ffffff', padding: '12px 24px', border_radius: '6px' };
                    } else if (innerType === 'image') {
                        innerBlock = { type: innerType, url: 'https://picsum.photos/600/300', alt: 'Marketing Banner', border_radius: '0px' };
                    } else if (innerType === 'divider') {
                        innerBlock = { type: innerType, color: '#e2e8f0', height: '2px', padding: '20px 0px' };
                    } else if (innerType === 'spacer') {
                        innerBlock = { type: innerType, height: '25px' };
                    }
                    
                    block.innerBlock = innerBlock;
                    this.reRenderCanvas();
                },
                
                moveBlock(from, to) {
                    if (from === null || to === null || from === to) return;
                    const block = this.editorBlocks.splice(from, 1)[0];
                    this.editorBlocks.splice(to, 0, block);
                    this.selectedBlockIndex = to;
                    this.reRenderCanvas();
                    this.reRenderCanvas();
                },
                
                moveBlockUp(idx) {
                    if (idx === 0) return;
                    const temp = this.editorBlocks[idx];
                    this.editorBlocks[idx] = this.editorBlocks[idx - 1];
                    this.editorBlocks[idx - 1] = temp;
                    this.selectedBlockIndex = idx - 1;
                    this.reRenderCanvas();
                },
                
                moveBlockDown(idx) {
                    if (idx === this.editorBlocks.length - 1) return;
                    const temp = this.editorBlocks[idx];
                    this.editorBlocks[idx] = this.editorBlocks[idx + 1];
                    this.editorBlocks[idx + 1] = temp;
                    this.selectedBlockIndex = idx + 1;
                    this.reRenderCanvas();
                },
                
                deleteBlock(idx) {
                    this.editorBlocks.splice(idx, 1);
                    this.selectedBlockIndex = null;
                    this.reRenderCanvas();
                },
                
                reRenderCanvas() {
                    // Forces Alpine to refresh layouts
                    this.editorBlocks = [...this.editorBlocks];
                    this.refreshIcons();
                },
                
                async saveAndLockCampaign() {
                    const ok = await this.askConfirm(
                        "Are you sure you want to Save & Lock this campaign design as an Automation Template?\n\nOnce locked, you will not be able to edit its design or broadcast it manually, but it will be safely available for Visual Flow Automations.",
                        "Lock Automation Template"
                    );
                    if (!ok) return;
                    this.editingCampaign.status = 'automation';
                    await this.saveCampaignDraft();
                    this.switchTab('campaigns');
                },

                async saveCampaignDraft(silent = false) {
                    const currentId = this.activeEditorVariantId || 'A';
                    let currentHtml = '';
                    if (this.editingCampaign.is_custom_html) {
                        currentHtml = this.editingCampaign.custom_html || '';
                        if (this.tenant.email_footer_html && !currentHtml.includes('api/embed/unsubscribe')) {
                            currentHtml += '<br>' + this.tenant.email_footer_html;
                        }
                    } else {
                        currentHtml = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                    }

                    if (currentId !== 'A') {
                        const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === currentId);
                        if (variant) {
                            variant.body_blocks = JSON.parse(JSON.stringify(this.editorBlocks));
                            variant.body_html = currentHtml;
                        }
                    } else {
                        this.editingCampaign.body_blocks = JSON.parse(JSON.stringify(this.editorBlocks));
                        this.editingCampaign.body_html = currentHtml;
                    }

                    try {
                        const res = await fetch(`/api/campaigns/${this.editingCampaign.id}`, {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                name: this.editingCampaign.name,
                                description: this.editingCampaign.description || '',
                                status: this.editingCampaign.status,
                                subject: this.editingCampaign.subject,
                                preheader: this.editingCampaign.preheader || '',
                                send_order: this.editingCampaign.send_order || 'inherit',
                                body_blocks: this.editingCampaign.body_blocks,
                                body_html: this.editingCampaign.body_html,
                                is_custom_html: this.editingCampaign.is_custom_html,
                                custom_html: this.editingCampaign.custom_html,
                                ab_testing_enabled: this.editingCampaign.ab_testing_enabled,
                                ab_test_ratio: this.editingCampaign.ab_test_ratio,
                                ab_test_hours: this.editingCampaign.ab_test_hours,
                                ab_winner_criteria: this.editingCampaign.ab_winner_criteria,
                                ab_variants: this.editingCampaign.ab_variants,
                                target_rules: this.editingCampaign.target_rules,
                                list_ids: this.editingCampaign.list_ids
                            })
                        });
                        if (res.ok) {
                            if (!silent) this.showToast('Campaign draft saved successfully');
                            await this.fetchCampaigns();
                        }
                    } catch(e) {}
                },
                
                async runCampaignLint(checkLinks = false) {
                    if (!this.editingCampaign || !this.editingCampaign.id) return;
                    this.lintLoading = true;
                    try {
                        if (!this.isEditingOptIn && !this.isEditingFooter) {
                            const currentId = this.activeEditorVariantId || 'A';
                            let currentHtml = '';
                            if (this.getEditorIsCustomHtml()) {
                                currentHtml = this.getEditorCustomHtmlString();
                            } else {
                                currentHtml = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                            }
                            if (currentId === 'A') {
                                this.editingCampaign.body_html = currentHtml;
                            } else {
                                const variant = (this.editingCampaign.ab_variants || []).find(v => v.id === currentId);
                                if (variant) variant.body_html = currentHtml;
                            }
                        }
                        const res = await fetch(`/api/campaigns/${this.editingCampaign.id}/lint`, {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                check_links: !!checkLinks,
                                subject: this.editingCampaign.subject,
                                preheader: this.editingCampaign.preheader,
                                is_custom_html: !!this.editingCampaign.is_custom_html,
                                body_html: this.editingCampaign.body_html,
                                custom_html: this.editingCampaign.custom_html,
                                ab_testing_enabled: !!this.editingCampaign.ab_testing_enabled,
                                ab_variants: this.editingCampaign.ab_variants,
                                list_ids: this.editingCampaign.list_ids,
                            })
                        });
                        if (res.ok) {
                            this.lintResult = await res.json();
                        } else {
                            const err = await res.json().catch(() => ({}));
                            this.showToast(err.detail || 'Deliverability check failed', 'error');
                        }
                    } catch (e) {
                        this.showToast(e.message, 'error');
                    } finally {
                        this.lintLoading = false;
                        this.refreshIcons();
                    }
                },

                async openLintModal() {
                    this.lintResult = null;
                    this.modals.campaignLint = true;
                    this.refreshIcons();
                    await this.runCampaignLint(false);
                },

                openLaunchModal() {
                    this.lintResult = null;
                    this.modals.confirmLaunch = true;
                    this.refreshIcons();
                    this.runCampaignLint(false);
                },

                openSendTestModal() {
                    this.testSendEmail = this.user ? this.user.email : '';
                    this.modals.sendTest = true;
                    this.refreshIcons();
                },

                async submitSendTestCampaign() {
                    if (!this.testSendEmail || !this.testSendEmail.includes('@')) {
                        this.showToast('Please enter a valid test email address', 'error');
                        return;
                    }
                    await this.saveCampaignDraft(true);
                    try {
                        const res = await fetch(`/api/campaigns/${this.editingCampaign.id}/send-test`, {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({ email: this.testSendEmail })
                        });
                        let data = {};
                        try {
                            data = await res.json();
                        } catch (jsonErr) {
                            data = { detail: res.statusText || 'Internal Server Error' };
                        }
                        if (res.ok) {
                            this.showToast(data.detail || 'Test email dispatched successfully!');
                            this.modals.sendTest = false;
                        } else {
                            this.showToast(data.detail || `Failed to send test email (Status ${res.status})`, 'error');
                        }
                    } catch (e) {
                        this.showToast(`Network error sending test email: ${e.message}`, 'error');
                    }
                },
                
                async runListHygieneCheck() {
                    if (!this.listSelected) return;
                    this.hygieneChecking = true;
                    this.hygieneResults = null;
                    this.modals.listHygiene = true;
                    this.refreshIcons();
                    try {
                        const res = await fetch(`/api/lists/${this.listSelected}/test-subscribers`, {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (!res.ok) throw new Error('Hygiene check failed');
                        const data = await res.json();
                        this.hygieneResults = data;
                    } catch (e) {
                        this.showToast(e.message, 'error');
                        this.modals.listHygiene = false;
                    } finally {
                        this.hygieneChecking = false;
                    }
                },
                
                async unsubscribeHygieneInvalid() {
                    if (!this.listSelected || !this.hygieneResults) return;
                    const invalidSubscribers = this.hygieneResults.results.filter(s => !s.domain_valid && s.status !== 'unsubscribed');
                    const invalidIds = invalidSubscribers.map(s => s.id);
                    if (invalidIds.length === 0) {
                        this.showToast('No active invalid subscribers to unsubscribe');
                        return;
                    }
                    try {
                        const res = await fetch(`/api/lists/${this.listSelected}/bulk-unsubscribe`, {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({ subscriber_ids: invalidIds })
                        });
                        if (!res.ok) throw new Error('Bulk unsubscribe failed');
                        const data = await res.json();
                        this.showToast(data.detail || 'Subscribers unsubscribed successfully!');
                        this.modals.listHygiene = false;
                        await this.fetchSubscribers();
                    } catch (e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async submitLaunchCampaign() {
                    this.modals.confirmLaunch = false;
                    try {
                          await this.saveCampaignDraft(true);
                          
                          const launchPayload = {
                              send_order: this.editingCampaign.send_order || 'inherit',
                          };
                          if (this.launchScheduling.enabled && this.launchScheduling.date) {
                              launchPayload.scheduled_send_at = this.launchScheduling.date;
                              launchPayload.timezone = this.launchScheduling.timezone;
                          }
                          
                          const res = await fetch(`/api/campaigns/${this.editingCampaign.id}/launch`, {
                              method: 'POST',
                              headers: {
                                  ...this.getAuthHeaders(),
                                  'Content-Type': 'application/json'
                              },
                              body: JSON.stringify(launchPayload)
                          });
                          
                          if (res.ok) {
                              this.showToast('Broadcast queue initiated!');
                              await this.fetchCampaigns();
                              this.switchTab('campaigns');
                          } else {
                              const err = await res.json();
                              throw new Error(err.detail || 'Failed');
                          }
                      } catch(e) {
                          this.showToast(e.message, 'error');
                      }
                },

                async pauseCampaign(id) {
                    try {
                        const res = await fetch(`/api/campaigns/${id}/pause`, {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Campaign sending paused');
                            await this.fetchCampaigns();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to pause campaign', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async resumeCampaign(id) {
                    try {
                        const res = await fetch(`/api/campaigns/${id}/resume`, {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Campaign sending resumed');
                            await this.fetchCampaigns();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to resume campaign', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async cancelCampaign(id) {
                    if (!await this.askConfirm('Are you sure you want to cancel sending this campaign? This will delete all unsent messages in the queue.', 'Cancel Broadcast', true)) return;
                    try {
                        const res = await fetch(`/api/campaigns/${id}/cancel`, {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Campaign broadcast cancelled');
                            await this.fetchCampaigns();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to cancel campaign', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                // Stats logs
                async openStatsModal(campaignId) {
                    this.showClickMapVisualizer = false;
                    this.clickMapHtml = '';
                    this.clickMapStats = [];
                    try {
                        const res = await fetch(`/api/campaigns/${campaignId}/stats`, { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.campaignStats = await res.json();
                            this.campaignStats.id = campaignId;
                            this.modals.stats = true;
                            this.refreshIcons();
                        }
                    } catch(e) {}
                },
                
                async loadClickMapOverlay() {
                    const campaignId = this.campaignStats.id;
                    if (!campaignId) return;
                    try {
                        const res = await fetch(`/api/campaigns/${campaignId}/click-map`, { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            const data = await res.json();
                            this.clickMapHtml = data.body_html;
                            this.clickMapStats = data.click_map;
                            
                            setTimeout(() => {
                                const iframe = document.getElementById('clickMapIframe');
                                if (!iframe) return;
                                
                                iframe.srcdoc = sanitizeFullHtmlForPreview(this.clickMapHtml || '<p style="color:#000; padding:20px;">No HTML template available.</p>');
                                iframe.onload = () => {
                                    const doc = iframe.contentDocument || iframe.contentWindow.document;
                                    if (!doc) return;
                                    
                                    const style = doc.createElement('style');
                                    style.textContent = `
                                        .click-overlay-bubble {
                                            position: absolute;
                                            background: linear-gradient(135deg, #ec4899, #f43f5e);
                                            color: #ffffff !important;
                                            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                                            font-size: 10px;
                                            font-weight: bold;
                                            padding: 2px 6px;
                                            border-radius: 12px;
                                            box-shadow: 0 3px 8px rgba(244, 63, 94, 0.4);
                                            pointer-events: none;
                                            z-index: 99999;
                                            white-space: nowrap;
                                            transform: translate(-50%, -100%);
                                            animation: popIn 0.3s ease-out;
                                            border: 1px solid rgba(255,255,255,0.2);
                                        }
                                        @keyframes popIn {
                                            0% { transform: translate(-50%, -100%) scale(0.6); opacity: 0; }
                                            100% { transform: translate(-50%, -100%) scale(1); opacity: 1; }
                                        }
                                    `;
                                    doc.head.appendChild(style);
                                    
                                    const normalizeUrl = (raw) => {
                                        if (!raw) return '';
                                        let u = raw.trim();
                                        const scheme = u.replace(/[\s\u0000-\u001f]+/g, '').toLowerCase();
                                        if (u === '#' || /^(?:javascript|vbscript|data):/.test(scheme)) return '';
                                        try {
                                            if (u.includes('/api/track/click/') && u.includes('url=')) {
                                                const parsed = new URL(u, window.location.origin);
                                                const target = parsed.searchParams.get('url');
                                                if (target) u = target;
                                            }
                                        } catch(e) {}
                                        try {
                                            const parsed = new URL(u, window.location.origin);
                                            const cleanPath = (parsed.pathname || '/').replace(/\/$/, '');
                                            return (parsed.hostname + cleanPath + parsed.search).toLowerCase();
                                        } catch(e) {
                                            return u.toLowerCase().replace(/\/$/, '');
                                        }
                                    };

                                    const totalClicksDenom = this.clickMapStats.reduce((sum, item) => sum + (item.clicks || 0), 0) || 1;
                                    const links = doc.getElementsByTagName('a');
                                    for (let a of links) {
                                        const url = a.getAttribute('href');
                                        const normUrl = normalizeUrl(url);
                                        if (!normUrl) continue;
                                        
                                        const matchingStats = this.clickMapStats.filter(x => {
                                            if (!x.url) return false;
                                            return normalizeUrl(x.url) === normUrl;
                                        });
                                        if (matchingStats.length > 0) {
                                            const aggClicks = matchingStats.reduce((s, m) => s + (m.clicks || 0), 0);
                                            const aggPct = Math.round(((aggClicks / totalClicksDenom) * 100) * 10) / 10;
                                            const bubble = doc.createElement('span');
                                            bubble.className = 'click-overlay-bubble';
                                            bubble.textContent = `${aggPct}% (${aggClicks})`;
                                            
                                            const pct = Math.min(100, Math.max(0, aggPct));
                                            const fontSize = Math.round(9 + (pct / 100) * 17);
                                            const py = Math.round(1 + (pct / 100) * 9);
                                            const px = Math.round(4 + (pct / 100) * 18);
                                            const radius = Math.round(8 + (pct / 100) * 20);
                                            const shadowBlur = Math.round(6 + (pct / 100) * 19);
                                            
                                            bubble.style.fontSize = `${fontSize}px`;
                                            bubble.style.padding = `${py}px ${px}px`;
                                            bubble.style.borderRadius = `${radius}px`;
                                            bubble.style.boxShadow = `0 4px ${shadowBlur}px rgba(244, 63, 94, ${(0.35 + (pct / 100) * 0.55).toFixed(2)})`;
                                            
                                            a.style.position = 'relative';
                                            a.appendChild(bubble);
                                        }
                                    }
                                };
                            }, 50);
                        }
                    } catch(e) {}
                },
                
                // Super Admin settings for Tenant registrations
                openCreateTenantModal() {
                    this.tenantForm = { id: null, name: '', max_sending_threads: 10, generate_dkim: true };
                    this.modals.createTenant = true;
                    this.refreshIcons();
                },
                
                openEditTenantModal(t) {
                    this.tenantForm = { id: t.id, name: t.name, max_sending_threads: t.max_sending_threads || 10, generate_dkim: false };
                    this.modals.createTenant = true;
                    this.refreshIcons();
                },
                
                async submitCreateTenant() {
                    try {
                        const url = this.tenantForm.id ? `/api/tenants/${this.tenantForm.id}` : '/api/tenants';
                        const method = this.tenantForm.id ? 'PUT' : 'POST';
                        const res = await fetch(url, {
                            method: method,
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(this.tenantForm)
                        });
                        if (res.ok) {
                            this.modals.createTenant = false;
                            this.showToast(this.tenantForm.id ? 'Tenant updated successfully' : 'Tenant created successfully');
                            await this.fetchTenants();
                        } else {
                            const err = await res.json();
                            throw new Error(err.detail || 'Failed');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                async deleteTenant(id) {
                    if (!await this.askConfirm('WARNING: Remove this tenant permanently? All lists, campaigns, and subscriber contacts will be lost.', 'Delete Workspace Tenant', true)) return;
                    try {
                        const res = await fetch(`/api/tenants/${id}`, {
                            method: 'DELETE',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            this.showToast('Tenant deleted');
                            await this.fetchTenants();
                        }
                    } catch(e) {}
                },
                
                // Badge color mappings
                getCampaignBadgeClass(status) {
                    const s = (status || '').toLowerCase().trim();
                    if (s === 'sent' || s === 'completed') return 'badge-success';
                    if (s === 'sending' || s === 'flushing') return 'badge-info';
                    if (s === 'paused') return 'badge-warning';
                    if (s === 'queued') return 'badge-warning';
                    if (s === 'cancelled') return 'badge-muted';
                    if (s === 'automation') return 'badge-purple';
                    return 'badge-muted'; // draft
                },
                
                openStatusExplainer(status) {
                    this.explainingStatus = status || 'draft';
                    this.modals.statusExplainer = true;
                    this.refreshIcons();
                },
                
                openSubscriberActivityModal(sub) {
                    this.selectedSubscriberEmail = sub.email;
                    this.subscriberActivities = [];
                    this.modals.subscriberActivity = true;
                    
                    fetch(`/api/lists/${this.listSelected}/subscribers/${sub.id}/activity`, {
                        headers: this.getAuthHeaders()
                    })
                    .then(res => {
                        if (res.ok) return res.json();
                        throw new Error(res.statusText);
                    })
                    .then(data => {
                        this.subscriberActivities = data;
                        this.$nextTick(() => {
                            if (typeof lucide !== 'undefined') {
                                lucide.createIcons();
                            }
                        });
                    })
                    .catch(err => {
                        console.error("Failed to load subscriber activity:", err);
                    });
                },

                formatDateTime(dateStr) {
                    if (!dateStr) return '-';
                    try {
                        const d = new Date(dateStr + (dateStr.endsWith('Z') ? '' : 'Z'));
                        return d.toLocaleString();
                    } catch(e) {
                        return dateStr;
                    }
                },

                getSubscriberBadgeClass(status) {
                    if (status === 'active') return 'badge-success';
                    if (status === 'unsubscribed') return 'badge-muted';
                    if (status === 'bounced') return 'badge-warning';
                    if (status === 'spam') return 'badge-danger';
                    if (status === 'deferred') return 'badge-warning';
                    if (status === 'failed') return 'badge-danger';
                    if (status === 'pending') return 'badge-info';
                    return 'badge-muted';
                },
                
                calculatePercentage(num, total) {
                    if (!total || total === 0) return 0;
                    return Math.round((num / total) * 100);
                },

                // Reports & Brand Upload additions
                async fetchReportData() {
                    let url = '/api/reports/history';
                    const params = [];
                    if (this.reportsFilterStartDate) {
                        const parts = this.reportsFilterStartDate.split('-');
                        const localStart = new Date(parts[0], parts[1] - 1, parts[2], 0, 0, 0, 0);
                        params.push(`start_date=${localStart.toISOString()}`);
                    }
                    if (this.reportsFilterEndDate) {
                        const parts = this.reportsFilterEndDate.split('-');
                        const localEnd = new Date(parts[0], parts[1] - 1, parts[2], 23, 59, 59, 999);
                        params.push(`end_date=${localEnd.toISOString()}`);
                    }
                    if (params.length > 0) {
                        url += '?' + params.join('&');
                    }
                    try {
                        const res = await fetch(url, { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            this.reportsData = await res.json();
                            this.renderReportsChart();
                        }
                    } catch(e) {
                        console.error('Failed to fetch reports data:', e);
                    }
                },
                
                resetReportsFilters() {
                    this.reportsFilterStartDate = '';
                    this.reportsFilterEndDate = '';
                    this.fetchReportData();
                },
                
                async loadReportSettings() {
                    try {
                        const res = await fetch('/api/reports/settings', { headers: this.getAuthHeaders() });
                        if (res.ok) {
                            const data = await res.json();
                            this.reportsSettings.retention_days = data.retention_days;
                            this.reportsSettings.frequency_hours = data.frequency_hours;
                        }
                    } catch(e) {
                        console.error('Failed to load reports settings:', e);
                    }
                },
                
                async saveReportSettings() {
                    try {
                        const res = await fetch('/api/reports/settings', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                retention_days: this.reportsSettings.retention_days,
                                frequency_hours: this.reportsSettings.frequency_hours
                            })
                        });
                        if (res.ok) {
                            this.showToast('Reports settings updated successfully');
                            await this.loadReportSettings();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to save settings', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                renderReportsChart() {
                    if (this.reportsChartTimeoutId) {
                        clearTimeout(this.reportsChartTimeoutId);
                        this.reportsChartTimeoutId = null;
                    }
                    if (this.reportsChart) {
                        try {
                            this.reportsChart.stop();
                            this.reportsChart.destroy();
                        } catch(e) {}
                        this.reportsChart = null;
                    }
                    this.reportsChartTimeoutId = setTimeout(() => {
                        this.reportsChartTimeoutId = null;
                        
                        // Guard: Only render if we are currently on the reports tab and Chart.js loaded
                        if (this.activeTab !== 'reports' || typeof Chart === 'undefined') return;
                        
                        const ctx = document.getElementById('reportsChart');
                        if (!ctx) return;
                        
                        // Bulletproof chart instance retrieval to prevent Canvas already in use errors
                        const existingChart = Chart.getChart(ctx);
                        if (existingChart) {
                            try {
                                existingChart.stop();
                                existingChart.destroy();
                            } catch(e) {}
                        }
                        
                        let days = 30;
                        let endingDate = null;
                        if (this.reportsFilterStartDate && this.reportsFilterEndDate) {
                            const start = new Date(this.reportsFilterStartDate);
                            const end = new Date(this.reportsFilterEndDate);
                            end.setHours(23, 59, 59, 999);
                            days = Math.max(1, Math.round((end - start) / (24 * 60 * 60 * 1000)));
                            endingDate = this.reportsFilterEndDate;
                        }
                        
                        const paddedReports = this.preparePaddedHistory(this.reportsData, days, this.reportsTimezone, endingDate);
                        const labels = paddedReports.map(r => r.date);
                        const subsData = paddedReports.map(r => r.subscriber_count);
                        const sentData = paddedReports.map(r => r.emails_sent);
                        const opensData = paddedReports.map(r => r.email_opens);
                        
                        try {
                            this.reportsChart = new Chart(ctx, {
                                type: 'line',
                                data: {
                                    labels: labels.length ? labels : ['No Data'],
                                    datasets: [
                                        {
                                            label: 'Subscribers',
                                            data: subsData.length ? subsData : [0],
                                            borderColor: '#10b981',
                                            backgroundColor: 'rgba(16, 185, 129, 0.05)',
                                            tension: 0.2,
                                            fill: true
                                        },
                                        {
                                            label: 'Emails Sent',
                                            data: sentData.length ? sentData : [0],
                                            borderColor: '#6366f1',
                                            backgroundColor: 'rgba(99, 102, 241, 0.05)',
                                            tension: 0.2,
                                            fill: true
                                        },
                                        {
                                            label: 'Opens',
                                            data: opensData.length ? opensData : [0],
                                            borderColor: '#f59e0b',
                                            backgroundColor: 'rgba(245, 158, 11, 0.05)',
                                            tension: 0.2,
                                            fill: true
                                        }
                                    ]
                                },
                                options: {
                                    responsive: true,
                                    maintainAspectRatio: false,
                                    animation: {
                                        duration: 1000,
                                        easing: 'easeOutQuart',
                                        delay: (context) => {
                                            if (context.type === 'data' && context.mode === 'default') {
                                                return context.dataIndex * 17;
                                            }
                                            return 0;
                                        }
                                    },
                                    scales: {
                                        y: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } },
                                        x: { grid: { color: 'rgba(255,255,255,0.05)' }, ticks: { color: '#94a3b8' } }
                                    },
                                    plugins: {
                                        legend: { labels: { color: '#f8fafc' } }
                                    }
                                }
                            });
                        } catch(e) {
                            console.error('Failed to create reports chart:', e);
                        }
                    }, 50);
                },
                
                async forceRecordSnapshot() {
                    try {
                        const res = await fetch('/api/reports/record-snapshot', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.showToast(data.message);
                            await this.fetchReportData();
                            await this.loadDashboardMetrics();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to record snapshot', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                printReport() {
                    window.print();
                },

                async uploadAppLogo(event) {
                    const file = event.target.files[0];
                    if (!file) return;
                    
                    this.logoFileName = file.name;
                    const formData = new FormData();
                    formData.append('file', file);
                    
                    try {
                        const res = await fetch('/api/auth/branding/logo', {
                            method: 'POST',
                            headers: this.getAuthHeaders(false),
                            body: formData
                        });
                        
                        if (res.ok) {
                            const data = await res.json();
                            this.globalSettings.app_logo = data.logo_url;
                            this.showToast('App branding logo uploaded successfully!');
                            this.logoVersion = Date.now();
                            
                            const favicon = document.querySelector("link[rel='icon']");
                            if (favicon) {
                                favicon.href = data.logo_url;
                            }
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to upload logo', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async resetAppLogo() {
                    try {
                        const res = await fetch('/api/auth/branding/logo/reset', {
                            method: 'POST',
                            headers: this.getAuthHeaders(false)
                        });
                        
                        if (res.ok) {
                            this.globalSettings.app_logo = null;
                            this.logoFileName = '';
                            this.logoVersion = Date.now();
                            this.showToast('App branding logo reset to default successfully!');
                            
                            const favicon = document.querySelector("link[rel='icon']");
                            if (favicon) {
                                favicon.href = '/branding/logo.png';
                            }
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to reset logo', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async resetHistory() {
                    try {
                        const res = await fetch('/api/tenants/reset/history', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        
                        if (res.ok) {
                            this.confirmResetHistory = false;
                            this.showToast('Historical metrics database cleared successfully.');
                            this.loadDashboardMetrics();
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to reset history database', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async downloadBackupBeforeWipe() {
                    try {
                        const res = await fetch('/api/admin/backups/create', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        if (res.ok) {
                            const data = await res.json();
                            if (data.backups && data.backups.length > 0) {
                                const latest = data.backups[0].filename;
                                window.location.href = `/api/admin/backups/download/${encodeURIComponent(latest)}`;
                                this.showToast('Backup download started.');
                            } else {
                                this.showToast('Failed to retrieve backup file details.', 'error');
                            }
                        } else {
                            this.showToast('Failed to create backup before wipe.', 'error');
                        }
                    } catch(e) {
                        this.showToast('Failed to create backup before wipe.', 'error');
                    }
                },

                async resetAllProgram() {
                    try {
                        const res = await fetch('/api/tenants/reset/all', {
                            method: 'POST',
                            headers: this.getAuthHeaders()
                        });
                        
                        if (res.ok) {
                            this.confirmResetAll = false;
                            this.showToast('Program reset complete. Redirecting to setup...');
                            localStorage.removeItem('polypress_token');
                            this.token = null;
                            setTimeout(() => {
                                window.location.reload();
                            }, 1000);
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to reset program', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },

                async openPreviewOnlyModal(campaign) {
                    let fullCampaign = campaign;
                    if (campaign && campaign.id && campaign.ab_testing_enabled && !campaign.ab_variants) {
                        try {
                            const res = await fetch(`/api/campaigns/${campaign.id}`, { headers: this.getAuthHeaders() });
                            if (res.ok) fullCampaign = await res.json();
                        } catch (e) {}
                    }
                    this.editingCampaign = fullCampaign;
                    this.previewVariantId = 'A';
                    this.modals.campaignPreview = true;
                    await this.updatePreviewIframe();
                    this.refreshIcons();
                },

                toggleTargetEngagement(star) {
                    if (!this.editingCampaign.target_rules) {
                        this.editingCampaign.target_rules = { tag: '', engagement: [], signup_after: '', signup_before: '', last_opened_days_under: '', last_opened_days_over: '', opens_count_over: '', opens_count_under: '', location_country: '' };
                    }
                    if (typeof this.editingCampaign.target_rules.engagement === 'string') {
                        const prev = this.editingCampaign.target_rules.engagement;
                        this.editingCampaign.target_rules.engagement = prev ? [parseInt(prev)] : [];
                    } else if (!this.editingCampaign.target_rules.engagement) {
                        this.editingCampaign.target_rules.engagement = [];
                    }
                    const idx = this.editingCampaign.target_rules.engagement.indexOf(star);
                    if (idx > -1) {
                        this.editingCampaign.target_rules.engagement.splice(idx, 1);
                    } else {
                        this.editingCampaign.target_rules.engagement.push(star);
                    }
                },
                
                openTargetPreviewModal() {
                    this.targetPreviewPage = 1;
                    this.targetPreviewFilter = { search: '', status: '' };
                    this.modals.targetPreview = true;
                    this.fetchTargetPreview();
                },
                
                async fetchTargetPreview() {
                    try {
                        const payload = {
                            list_ids: this.editingCampaign.list_ids || (this.editingCampaign.list_id ? [this.editingCampaign.list_id] : []),
                            target_rules: this.editingCampaign.target_rules || {}
                        };
                        const searchParams = new URLSearchParams({
                            search: this.targetPreviewFilter.search,
                            status: this.targetPreviewFilter.status,
                            page: this.targetPreviewPage,
                            limit: 50
                        });
                        
                        const res = await fetch(`/api/campaigns/${this.editingCampaign.id}/preview-target-subscribers?${searchParams.toString()}`, {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(payload)
                        });
                        if (res.ok) {
                            const data = await res.json();
                            this.targetPreviewData = data.subscribers;
                            this.targetPreviewTotal = data.total;
                            this.refreshIcons();
                        }
                    } catch(e) {
                        console.error('Failed to fetch target preview:', e);
                    }
                },
                
                formatPurgeTime(createdAtStr) {
                    if (!createdAtStr) return 'N/A';
                    const createdDate = new Date(createdAtStr.endsWith('Z') ? createdAtStr : createdAtStr + 'Z');
                    const purgeDate = new Date(createdDate.getTime() + 3 * 24 * 60 * 60 * 1000);
                    const now = new Date();
                    const diffMs = purgeDate - now;
                    if (diffMs <= 0) return 'Expired/Processing';
                    
                    const diffHours = Math.floor(diffMs / (60 * 60 * 1000));
                    if (diffHours >= 24) {
                        const days = Math.floor(diffHours / 24);
                        const hours = diffHours % 24;
                        return `${days}d ${hours}h left`;
                    } else if (diffHours > 0) {
                        const mins = Math.floor((diffMs % (60 * 60 * 1000)) / (60 * 1000));
                        return `${diffHours}h ${mins}m left`;
                    } else {
                        const mins = Math.floor(diffMs / (60 * 1000));
                        return `${mins}m left`;
                    }
                },
                
                editOptInTemplate() {
                    this.isEditingOptIn = true;
                    this.optInSubject = this.tenant.double_opt_in_subject || 'Confirm Your Subscription';
                    
                    const defaultBlocks = [
                        { type: 'heading', text: 'Confirm Your Subscription', align: 'center', color: '#ffffff', size: '28px', padding: '12px 0px' },
                        { type: 'paragraph', text: 'Thank you for signing up! Please click the button below to confirm your subscription and start receiving newsletter updates from us.', align: 'center', color: '#cbd5e1', size: '16px', padding: '10px 0px' },
                        { type: 'button', text: 'Confirm Subscription', url: '{{confirm_url}}', align: 'center', bg_color: '#6366f1', text_color: '#ffffff', border_radius: '8px', padding: '12px 24px' }
                    ];
                    
                    let blocks = this.tenant.double_opt_in_body_blocks;
                    if (typeof blocks === 'string') {
                        try {
                            blocks = JSON.parse(blocks);
                        } catch(e) {
                            blocks = null;
                        }
                    }
                    this.selectedBlockIndex = null;
                    this.editorBlocks = blocks || defaultBlocks;
                    this.switchTab('editor');
                },
                
                async saveOptInTemplate() {
                    let html;
                    if (this.tenant.double_opt_in_is_custom_html) {
                        html = this.tenant.double_opt_in_custom_html || '';
                    } else {
                        html = compileBlocksToHtml(this.editorBlocks, this.tenant.email_footer_html);
                    }
                    try {
                        const res = await fetch('/api/tenants/my', {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                double_opt_in_subject: this.optInSubject,
                                double_opt_in_body_blocks: this.editorBlocks,
                                double_opt_in_body_html: html,
                                double_opt_in_is_custom_html: this.tenant.double_opt_in_is_custom_html,
                                double_opt_in_custom_html: this.tenant.double_opt_in_custom_html
                            })
                        });
                        if (res.ok) {
                            this.showToast('Double Opt-In email template saved');
                            await this.fetchTenant();
                            this.switchTab('settings');
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to save template', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                editFooterTemplate() {
                    this.isEditingFooter = true;
                    
                    const defaultBlocks = [
                        { type: 'paragraph', text: 'You are receiving this email because you subscribed to our newsletter list.\nUnsubscribe from this list.', align: 'center', color: '#9ca3af', size: '12px', padding: '10px 0px' }
                    ];
                    
                    let blocks = this.tenant.email_footer_blocks;
                    if (typeof blocks === 'string') {
                        try {
                            blocks = JSON.parse(blocks);
                        } catch(e) {
                            blocks = null;
                        }
                    }
                    this.selectedBlockIndex = null;
                    this.editorBlocks = blocks || defaultBlocks;
                    this.switchTab('editor');
                },
                
                async saveFooterTemplate() {
                    let html;
                    if (this.tenant.email_footer_is_custom_html) {
                        html = this.tenant.email_footer_custom_html || '';
                    } else {
                        html = compileBlocksToHtml(this.editorBlocks, null, true);
                    }
                    try {
                        const res = await fetch('/api/tenants/my', {
                            method: 'PUT',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                email_footer_blocks: this.editorBlocks,
                                email_footer_html: html,
                                email_footer_is_custom_html: this.tenant.email_footer_is_custom_html,
                                email_footer_custom_html: this.tenant.email_footer_custom_html
                            })
                        });
                        if (res.ok) {
                            this.showToast('Custom email footer template saved');
                            await this.fetchTenant();
                            this.switchTab('settings');
                        } else {
                            const err = await res.json();
                            this.showToast(err.detail || 'Failed to save footer template', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    }
                },
                
                openInsertLinkPopup(blockIndex, field) {
                    let id = 'editor-text-input';
                    if (field === 'left') id = 'editor-left-text-input';
                    if (field === 'right') id = 'editor-right-text-input';
                    
                    const el = document.getElementById(id);
                    if (el) {
                        this.lastFocusedInput = {
                            id: id,
                            selectionStart: el.selectionStart,
                            selectionEnd: el.selectionEnd
                        };
                        
                        const selectedText = el.value.substring(el.selectionStart, el.selectionEnd);
                        this.linkForm.text = selectedText || '';
                    } else {
                        this.lastFocusedInput = { id: id, selectionStart: 0, selectionEnd: 0 };
                        this.linkForm.text = '';
                    }
                    this.linkForm.url = 'https://';
                    this.modals.insertLink = true;
                    this.refreshIcons();
                },
                
                submitInsertLink() {
                    if (!this.linkForm.url || this.linkForm.url.trim() === '') {
                        this.showToast('Please enter a target URL', 'warning');
                        return;
                    }
                    
                    const text = this.linkForm.text || 'Link';
                    const url = this.linkForm.url;
                    const linkHtml = `<a href="${url}" style="color: #6366f1; text-decoration: underline;">${text}</a>`;
                    
                    const id = this.lastFocusedInput.id;
                    const el = document.getElementById(id);
                    
                    if (el) {
                        const start = this.lastFocusedInput.selectionStart || 0;
                        const end = this.lastFocusedInput.selectionEnd || 0;
                        const val = el.value;
                        const newVal = val.substring(0, start) + linkHtml + val.substring(end);
                        
                        if (id === 'editor-text-input') {
                            this.editorBlocks[this.selectedBlockIndex].text = newVal;
                        } else if (id === 'editor-left-text-input') {
                            this.editorBlocks[this.selectedBlockIndex].left.text = newVal;
                        } else if (id === 'editor-right-text-input') {
                            this.editorBlocks[this.selectedBlockIndex].right.text = newVal;
                        }
                    } else {
                        if (id === 'editor-text-input') {
                            this.editorBlocks[this.selectedBlockIndex].text = (this.editorBlocks[this.selectedBlockIndex].text || '') + linkHtml;
                        } else if (id === 'editor-left-text-input') {
                            this.editorBlocks[this.selectedBlockIndex].left.text = (this.editorBlocks[this.selectedBlockIndex].left.text || '') + linkHtml;
                        } else if (id === 'editor-right-text-input') {
                            this.editorBlocks[this.selectedBlockIndex].right.text = (this.editorBlocks[this.selectedBlockIndex].right.text || '') + linkHtml;
                        }
                    }
                    
                    this.modals.insertLink = false;
                    this.reRenderCanvas();
                },
                
                async testSmtpConnection() {
                    if (!this.smtpTestEmail) {
                        this.showToast('Please enter a recipient email address for the test', 'warning');
                        return;
                    }
                    this.testingSmtp = true;
                    try {
                        const payload = {
                            name: this.tenant.name,
                            smtp_host: this.tenant.smtp_host,
                            smtp_port: this.tenant.smtp_port ? parseInt(this.tenant.smtp_port) : null,
                            smtp_username: this.tenant.smtp_username,
                            smtp_password: this.tenant.smtp_password,
                            smtp_use_ssl: this.tenant.smtp_use_ssl,
                            smtp_use_tls: this.tenant.smtp_use_tls,
                            direct_send: this.tenant.direct_send,
                            direct_send_opportunistic_tls: this.tenant.direct_send_opportunistic_tls,
                            dkim_domain: this.tenant.dkim_domain,
                            dkim_selector: this.tenant.dkim_selector,
                            dkim_private_key: this.tenant.dkim_private_key,
                            bounce_email: this.tenant.bounce_email,
                            test_email: this.smtpTestEmail
                        };
                        const res = await fetch('/api/tenants/test-smtp', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(payload)
                        });
                        const data = await res.json();
                        if (res.ok && data.success) {
                            this.showToast(data.detail);
                        } else {
                            this.showToast(data.detail || 'Test send failed', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    } finally {
                        this.testingSmtp = false;
                    }
                },
                
                async testImapConnection() {
                    this.testingImap = true;
                    try {
                        const payload = {
                            imap_host: this.tenant.imap_host,
                            imap_port: this.tenant.imap_port ? parseInt(this.tenant.imap_port) : null,
                            imap_username: this.tenant.imap_username,
                            imap_password: this.tenant.imap_password,
                            imap_use_ssl: this.tenant.imap_use_ssl
                        };
                        const res = await fetch('/api/tenants/test-imap', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(payload)
                        });
                        const data = await res.json();
                        if (res.ok && data.success) {
                            this.showToast(data.detail);
                        } else {
                            this.showToast(data.detail || 'IMAP test failed', 'error');
                        }
                    } catch(e) {
                        this.showToast(e.message, 'error');
                    } finally {
                        this.testingImap = false;
                    }
                },
                
                startLoopbackTest() {
                    this.loopbackTestSteps = [
                        { title: 'Dispatch Test Email', detail: 'Using SMTP/MTA settings to send bounce loopback email...', status: 'pending', error_detail: '' },
                        { title: 'Receive & Search Inbox', detail: 'Waiting and scanning IMAP inbox for the test email...', status: 'pending', error_detail: '' },
                        { title: 'Parse and Verify Headers', detail: 'Validating custom headers to confirm tracking functionality...', status: 'pending', error_detail: '' }
                    ];
                    this.modals.loopbackTest = true;
                    this.refreshIcons();
                    this.runLoopbackTest();
                },
                
                async runLoopbackTest() {
                    const smtpPayload = {
                        smtp_host: this.tenant.smtp_host,
                        smtp_port: this.tenant.smtp_port ? parseInt(this.tenant.smtp_port) : null,
                        smtp_username: this.tenant.smtp_username,
                        smtp_password: this.tenant.smtp_password,
                        smtp_use_ssl: this.tenant.smtp_use_ssl,
                        smtp_use_tls: this.tenant.smtp_use_tls,
                        direct_send: this.tenant.direct_send,
                        direct_send_opportunistic_tls: this.tenant.direct_send_opportunistic_tls,
                        mta_from_prefix: this.tenant.mta_from_prefix,
                        dkim_domain: this.tenant.dkim_domain,
                        bounce_email: this.tenant.bounce_email,
                        imap_username: this.tenant.imap_username
                    };
                    
                    const imapPayload = {
                        imap_host: this.tenant.imap_host,
                        imap_port: this.tenant.imap_port ? parseInt(this.tenant.imap_port) : null,
                        imap_username: this.tenant.imap_username,
                        imap_password: this.tenant.imap_password,
                        imap_use_ssl: this.tenant.imap_use_ssl
                    };
                    
                    // --- STEP 1: Dispatch Test Email ---
                    this.loopbackTestSteps[0].status = 'loading';
                    let token = '';
                    try {
                        const res = await fetch('/api/tenants/test-imap/send', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify(smtpPayload)
                        });
                        const data = await res.json();
                        if (res.ok && data.success) {
                            token = data.token;
                            this.loopbackTestSteps[0].status = 'success';
                            this.loopbackTestSteps[0].detail = data.detail || 'Test email dispatched successfully!';
                        } else {
                            throw new Error(data.detail || 'Failed to dispatch test email');
                        }
                    } catch(err) {
                        this.loopbackTestSteps[0].status = 'error';
                        this.loopbackTestSteps[0].error_detail = err.message;
                        this.loopbackTestSteps[1].status = 'pending';
                        this.loopbackTestSteps[1].detail = 'Skipped because Step 1 failed.';
                        this.loopbackTestSteps[2].status = 'pending';
                        this.loopbackTestSteps[2].detail = 'Skipped because Step 1 failed.';
                        this.refreshIcons();
                        return;
                    }
                    this.refreshIcons();
                    
                    // --- STEP 2: Receive & Search Inbox ---
                    this.loopbackTestSteps[1].status = 'loading';
                    this.refreshIcons();
                    
                    // --- STEP 3: Parse and Verify Headers ---
                    try {
                        const res = await fetch('/api/tenants/test-imap/receive', {
                            method: 'POST',
                            headers: this.getAuthHeaders(),
                            body: JSON.stringify({
                                ...imapPayload,
                                token: token
                            })
                        });
                        const data = await res.json();
                        if (res.ok && data.success) {
                            this.loopbackTestSteps[1].status = 'success';
                            this.loopbackTestSteps[1].detail = 'Test email found in bounce inbox.';
                            this.loopbackTestSteps[2].status = 'success';
                            this.loopbackTestSteps[2].detail = data.detail || 'All tracking headers validated successfully.';
                        } else {
                            throw new Error(data.detail || 'Failed to receive or parse test email');
                        }
                    } catch(err) {
                        this.loopbackTestSteps[1].status = 'error';
                        this.loopbackTestSteps[1].error_detail = err.message;
                        this.loopbackTestSteps[2].status = 'error';
                        this.loopbackTestSteps[2].error_detail = 'Could not verify headers because email fetch failed.';
                        this.refreshIcons();
                        return;
                    }
                    this.refreshIcons();
                },
                
                openDnsDetailsModal(recordType, title) {
                    this.dnsDetailRecord = {
                        type: recordType,
                        title: title,
                        sources: this.dnsTestResults[recordType] ? this.dnsTestResults[recordType].sources : { local: [], cloudflare: [], google: [], quad9: [] }
                    };
                    this.modals.dnsDetails = true;
                    this.refreshIcons();
                }
            };
        }
