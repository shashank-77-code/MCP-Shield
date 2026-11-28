/**
 * MCP Shield — Design Tokens
 * Premium editorial design meets technical cybersecurity.
 */

export const colors = {
  /* Surfaces */
  ivory:        '#F5F3EC',
  ivoryHover:   '#ECEAE2',
  ivoryMuted:   '#E8E6DE',
  cream:        '#FAF9F5',
  white:        '#FFFFFF',

  /* Text */
  ink:          '#171916',
  inkSoft:      '#2A2D27',
  charcoal:     '#686B64',
  charcoalMid:  '#8A8D86',
  stone:        '#A8AAA3',

  /* Accents */
  emerald:      '#176B4D',
  emeraldLight: '#1E8A63',
  emeraldPale:  '#E8F5EE',
  emeraldDark:  '#0E4A35',

  orange:       '#D97745',
  orangeLight:  '#E8945F',
  orangePale:   '#FDF3EC',
  orangeDark:   '#B35E32',

  red:          '#C4383A',
  redLight:     '#D65456',
  redPale:      '#FBF0F0',
  redDark:      '#9E2B2D',

  /* Borders & Dividers */
  border:       '#DCDCD3',
  borderLight:  '#E8E8E0',
  borderDark:   '#C4C4BA',

  /* Dark Technical Sections */
  forest:       '#101C19',
  forestMid:    '#1A2B27',
  forestLight:  '#243B36',
  forestText:   '#B8CDC6',
  forestMuted:  '#7A9A91',
};

export const typography = {
  /* Editorial serif for selected hero headlines */
  serif:    "'Playfair Display', Georgia, 'Times New Roman', serif",
  /* Clean sans-serif for body text */
  sans:     "'Inter', 'DM Sans', system-ui, -apple-system, sans-serif",
  /* Restrained monospace for technical info */
  mono:     "'JetBrains Mono', 'DM Mono', 'SF Mono', 'Fira Code', monospace",
};

export const fontSizes = {
  heroXl:   'clamp(56px, 7vw, 96px)',
  heroLg:   'clamp(42px, 5vw, 72px)',
  heroMd:   'clamp(32px, 4vw, 52px)',
  h1:       'clamp(28px, 3vw, 42px)',
  h2:       'clamp(24px, 2.5vw, 36px)',
  h3:       '20px',
  h4:       '16px',
  body:     '15px',
  bodySmall:'13px',
  caption:  '11px',
  micro:    '10px',
};

export const spacing = {
  xs:   '4px',
  sm:   '8px',
  md:   '16px',
  lg:   '24px',
  xl:   '32px',
  xxl:  '48px',
  xxxl: '64px',
  huge: '96px',
  mega: '128px',
};

export const layout = {
  maxWidth:       '1240px',
  contentWidth:   '960px',
  narrowWidth:    '720px',
  sidebarWidth:   '260px',
  headerHeight:   '72px',
  borderRadius:   '3px',
  borderRadiusMd: '6px',
  borderRadiusLg: '10px',
};

export const transitions = {
  fast:   '150ms cubic-bezier(0.25, 0.1, 0.25, 1)',
  normal: '250ms cubic-bezier(0.25, 0.1, 0.25, 1)',
  slow:   '400ms cubic-bezier(0.25, 0.1, 0.25, 1)',
  spring: '500ms cubic-bezier(0.34, 1.56, 0.64, 1)',
};

export const shadows = {
  subtle:   '0 1px 3px rgba(23, 25, 22, 0.04)',
  card:     '0 2px 8px rgba(23, 25, 22, 0.06)',
  elevated: '0 4px 16px rgba(23, 25, 22, 0.08)',
  deep:     '0 8px 32px rgba(23, 25, 22, 0.12)',
};
