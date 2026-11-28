/**
 * MCP Shield — Control Room Sidebar
 */

const sections = [
  { id: 'overview',     label: 'Overview',      icon: 'grid' },
  { id: 'activity',     label: 'Live Activity', icon: 'activity' },
  { id: 'workspaces',   label: 'Workspaces',    icon: 'folder' },
  { id: 'permissions',  label: 'Permissions',   icon: 'shield' },
  { id: 'approvals',    label: 'Approvals',     icon: 'check' },
  { id: 'attack-paths', label: 'Attack Paths',  icon: 'alert' },
  { id: 'audit',        label: 'Audit History', icon: 'list' },
  { id: 'settings',     label: 'Settings',      icon: 'settings' },
];

const icons = {
  grid:     '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><rect x="2" y="2" width="5" height="5" rx="1"/><rect x="9" y="2" width="5" height="5" rx="1"/><rect x="2" y="9" width="5" height="5" rx="1"/><rect x="9" y="9" width="5" height="5" rx="1"/></svg>',
  activity: '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><polyline points="2 8 5 4 8 10 11 6 14 8"/></svg>',
  folder:   '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M2 4h4l2 2h6v7H2V4z"/></svg>',
  shield:   '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M8 2L3 4.5v4c0 3 2.2 5.2 5 6 2.8-.8 5-3 5-6v-4L8 2z"/></svg>',
  check:    '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="6"/><polyline points="5.5 8 7.5 10 10.5 6"/></svg>',
  alert:    '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><path d="M8 2L1.5 13h13L8 2z"/><line x1="8" y1="6" x2="8" y2="9"/><circle cx="8" cy="11" r="0.6" fill="currentColor"/></svg>',
  list:     '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><line x1="5" y1="4" x2="14" y2="4"/><line x1="5" y1="8" x2="14" y2="8"/><line x1="5" y1="12" x2="14" y2="12"/><circle cx="2.5" cy="4" r="0.8" fill="currentColor"/><circle cx="2.5" cy="8" r="0.8" fill="currentColor"/><circle cx="2.5" cy="12" r="0.8" fill="currentColor"/></svg>',
  settings: '<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4"><circle cx="8" cy="8" r="2.5"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.3 3.3l1.4 1.4M11.3 11.3l1.4 1.4M3.3 12.7l1.4-1.4M11.3 4.7l1.4-1.4"/></svg>',
};

export function renderSidebar(container, activeSection = 'overview', onNavigate) {
  container.innerHTML = `
    <aside class="sidebar" role="navigation" aria-label="Control Room">
      <div class="sidebar__header">
        <span class="sidebar__label">Control Room</span>
      </div>
      <ul class="sidebar__list">
        ${sections.map(s => `
          <li>
            <button class="sidebar__item ${s.id === activeSection ? 'sidebar__item--active' : ''}"
                    data-section="${s.id}" type="button">
              <span class="sidebar__icon" aria-hidden="true">${icons[s.id] || ''}</span>
              <span class="sidebar__text">${s.label}</span>
              ${s.id === 'approvals' ? '<span class="sidebar__badge" id="sidebar-approval-count" hidden>0</span>' : ''}
            </button>
          </li>
        `).join('')}
      </ul>
    </aside>
  `;

  container.querySelectorAll('.sidebar__item').forEach(btn => {
    btn.addEventListener('click', () => {
      if (onNavigate) onNavigate(btn.dataset.section);
      container.querySelectorAll('.sidebar__item').forEach(b => b.classList.remove('sidebar__item--active'));
      btn.classList.add('sidebar__item--active');
    });
  });
}

export function updateSidebarBadge(count) {
  const badge = document.getElementById('sidebar-approval-count');
  if (!badge) return;
  badge.textContent = String(count);
  badge.hidden = count === 0;
}
