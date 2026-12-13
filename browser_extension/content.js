// =====================================================================
// PhishGuard Extension — Privacy-First Single Opened Email Extractor
//
// Privacy Guarantee:
//   - Only runs when explicitly triggered by the user clicking Scan
//     in the PhishGuard popup.
//   - Reads ONLY the single currently opened email in Gmail or Outlook Web
//     (never reads the inbox list or scans emails in the background).
// =====================================================================

(function () {
  if (window.__PHISHGUARD_CONTENT_LOADED__) {
    return;
  }
  window.__PHISHGUARD_CONTENT_LOADED__ = true;

  const MAX_BODY_CHARS = 35000;

  function cleanText(str) {
    return (str || '').replace(/\r\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
  }

  /**
   * Collect visible text plus hidden <a href="http..."> targets that might not
   * appear verbatim in anchor text (e.g., <a href="http://evil.xyz">Verify Now</a>).
   */
  function extractBodyWithLinks(container) {
    if (!container) return '';
    const text = cleanText(container.innerText || container.textContent || '');
    const hiddenLinks = [];
    const seen = new Set();

    try {
      const anchors = container.querySelectorAll('a[href]');
      for (const a of anchors) {
        const href = (a.getAttribute('href') || '').trim();
        if (!/^https?:\/\//i.test(href)) continue;
        // Skip Gmail / Outlook safe-image proxy or tiny tracking noise beyond 15 links
        if (seen.has(href) || text.includes(href)) continue;
        seen.add(href);
        hiddenLinks.push(href);
        if (hiddenLinks.length >= 12) break;
      }
    } catch (_err) {
      // Ignore DOM edge errors
    }

    let combined = text;
    if (hiddenLinks.length > 0) {
      combined += '\n\n[Extracted Links]\n' + hiddenLinks.join('\n');
    }
    return combined.slice(0, MAX_BODY_CHARS);
  }

  function extractFromGmail() {
    // Subject in opened conversation view
    const subjectEl = document.querySelector('h2.hP');
    const subject = cleanText(subjectEl ? subjectEl.textContent : '');

    // Latest visible expanded message body
    const bodyNodes = Array.from(document.querySelectorAll('.a3s.aiL, .a3s')).filter((el) => {
      return el && el.offsetParent !== null && cleanText(el.innerText).length > 0;
    });
    const activeBodyEl = bodyNodes.length > 0 ? bodyNodes[bodyNodes.length - 1] : null;
    const body = extractBodyWithLinks(activeBodyEl);

    // Sender email address from the latest visible message header
    let sender = '';
    const senderNodes = Array.from(document.querySelectorAll('span.gD[email], .gD')).filter(
      (el) => el && el.offsetParent !== null
    );
    if (senderNodes.length > 0) {
      const sEl = senderNodes[senderNodes.length - 1];
      const emailAttr = (sEl.getAttribute('email') || '').trim();
      const nameTxt = cleanText(sEl.getAttribute('name') || sEl.textContent || '');
      if (emailAttr && nameTxt && nameTxt.toLowerCase() !== emailAttr.toLowerCase()) {
        sender = `${nameTxt} <${emailAttr}>`;
      } else {
        sender = emailAttr || nameTxt;
      }
    }

    if (!sender) {
      const fallbackSender = document.querySelector('.go');
      if (fallbackSender) {
        sender = cleanText(fallbackSender.textContent).replace(/[<>]/g, '');
      }
    }

    const found = Boolean(body || subject);
    return {
      found,
      provider: 'Gmail',
      sender,
      subject,
      body,
      pageUrl: window.location.href,
    };
  }

  function extractFromOutlook() {
    // Subject
    let subject = '';
    const subjectSelectors = [
      '[data-app-section="ConversationContainer"] [role="heading"]',
      'div[role="main"] span[title].allowTextSelection',
      '[aria-label="Reading Pane"] [role="heading"]',
      'h2',
    ];
    for (const sel of subjectSelectors) {
      const el = document.querySelector(sel);
      const txt = cleanText(el ? el.textContent : '');
      if (txt && txt.length >= 2 && txt.length <= 300) {
        subject = txt;
        break;
      }
    }

    // Body
    let activeBodyEl = null;
    const bodySelectors = [
      '[aria-label="Message body"]',
      '[data-testid="MessageBody"]',
      'div[role="document"]',
      '.ReadingPaneContents',
    ];
    for (const sel of bodySelectors) {
      const nodes = Array.from(document.querySelectorAll(sel)).filter(
        (el) => el && el.offsetParent !== null && cleanText(el.innerText).length > 0
      );
      if (nodes.length > 0) {
        activeBodyEl = nodes[nodes.length - 1];
        break;
      }
    }
    const body = extractBodyWithLinks(activeBodyEl);

    // Sender
    let sender = '';
    const senderSelectors = [
      '[data-testid="MessageHeader"] span[title*="@"]',
      '[aria-label="Reading Pane"] span[title*="@"]',
      'button[aria-label*="@"]',
      'span[class*="OZZZK"]',
    ];
    for (const sel of senderSelectors) {
      const el = document.querySelector(sel);
      if (!el) continue;
      const candidate =
        el.getAttribute('title') || el.getAttribute('aria-label') || el.textContent || '';
      const emailMatch = candidate.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
      if (emailMatch) {
        sender = cleanText(candidate).slice(0, 180);
        break;
      }
    }

    const found = Boolean(body || subject);
    return {
      found,
      provider: 'Outlook Web',
      sender,
      subject,
      body,
      pageUrl: window.location.href,
    };
  }

  function extractOpenedEmail() {
    const host = (window.location.hostname || '').toLowerCase();

    if (host.includes('mail.google.com')) {
      return extractFromGmail();
    }
    if (
      host.includes('outlook.live.com') ||
      host.includes('outlook.office.com') ||
      host.includes('outlook.office365.com')
    ) {
      return extractFromOutlook();
    }

    // Optional fallback: if user selected suspicious text on any webpage
    const selectedText = cleanText(window.getSelection ? String(window.getSelection()) : '');
    if (selectedText.length >= 15) {
      return {
        found: true,
        provider: 'Selected Text',
        sender: '',
        subject: cleanText(document.title).slice(0, 200),
        body: selectedText.slice(0, MAX_BODY_CHARS),
        pageUrl: window.location.href,
      };
    }

    return {
      found: false,
      provider: 'Unsupported Page',
      sender: '',
      subject: '',
      body: '',
      pageUrl: window.location.href,
    };
  }

  chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
    if (message && message.action === 'EXTRACT_OPENED_EMAIL') {
      try {
        sendResponse({ ok: true, data: extractOpenedEmail() });
      } catch (err) {
        sendResponse({ ok: false, error: String(err && err.message ? err.message : err) });
      }
      return true;
    }
    return false;
  });
})();
