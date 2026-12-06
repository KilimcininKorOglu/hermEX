import fs from 'node:fs';
import path from 'node:path';
import {themes as prismThemes} from 'prism-react-renderer';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

const hermexVersion = fs
  .readFileSync(path.resolve(__dirname, '../VERSION'), 'utf8')
  .trim();

const config: Config = {
  title: 'hermEX',
  tagline: 'Modular, native Microsoft Exchange Server replacement in Go',
  favicon: 'img/favicon.svg',

  url: 'https://docs.hermexmail.com',
  baseUrl: '/',
  organizationName: 'KilimcininKorOglu',
  projectName: 'hermEX',
  trailingSlash: false,

  onBrokenLinks: 'throw',
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: 'throw',
    },
  },

  i18n: {
    defaultLocale: 'en',
    locales: ['en', 'tr'],
    localeConfigs: {
      en: {
        label: 'English',
        htmlLang: 'en',
      },
      tr: {
        label: 'Türkçe',
        htmlLang: 'tr',
      },
    },
  },

  headTags: [
    {
      tagName: 'script',
      attributes: {
        type: 'application/ld+json',
      },
      innerHTML: JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'WebSite',
        name: 'hermEX Documentation',
        url: 'https://docs.hermexmail.com',
        inLanguage: ['en', 'tr'],
      }),
    },
    {
      tagName: 'script',
      attributes: {
        type: 'application/ld+json',
      },
      innerHTML: JSON.stringify({
        '@context': 'https://schema.org',
        '@type': 'SoftwareApplication',
        name: 'hermEX',
        description:
          'Modular, native Microsoft Exchange Server replacement in Go supporting IMAP, POP3, SMTP, ActiveSync, EWS, MAPI/HTTP, CalDAV, CardDAV, and JMAP.',
        applicationCategory: 'BusinessApplication',
        operatingSystem: 'Linux',
        softwareVersion: hermexVersion,
        url: 'https://docs.hermexmail.com',
        sameAs: 'https://github.com/KilimcininKorOglu/hermEX',
      }),
    },
  ],

  presets: [
    [
      'classic',
      {
        docs: {
          path: '../docs',
          routeBasePath: '/',
          sidebarPath: './sidebars.ts',
          lastVersion: 'current',
          versions: {
            current: {
              label: `v${hermexVersion}`,
            },
          },
        },
        blog: false,
        sitemap: {
          changefreq: 'weekly',
          priority: 0.5,
          ignorePatterns: ['/search', '/tr/search'],
          filename: 'sitemap.xml',
        },
        theme: {
          customCss: './src/css/custom.css',
        },
      } satisfies Preset.Options,
    ],
  ],

  themes: [
    [
      '@easyops-cn/docusaurus-search-local',
      {
        hashed: true,
        language: ['en', 'tr'],
        docsRouteBasePath: '/',
        docsDir: '../docs',
        indexBlog: false,
      },
    ],
  ],

  themeConfig: {
    image: 'https://docs.hermexmail.com/img/social-card.png',
    metadata: [
      {name: 'robots', content: 'index, follow'},
      {name: 'theme-color', content: '#4f46e5'},
      {name: 'application-name', content: 'hermEX Documentation'},
      {
        name: 'keywords',
        content:
          'hermEX, Microsoft Exchange replacement, Go mail server, IMAP, POP3, SMTP, ActiveSync, EWS, MAPI/HTTP, CalDAV, CardDAV, JMAP, MariaDB Galera, OpenLDAP, Active Directory, LDAP',
      },
      {property: 'og:type', content: 'website'},
      {property: 'og:site_name', content: 'hermEX Documentation'},
    ],
    colorMode: {
      defaultMode: 'light',
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'hermEX Docs',
      logo: {
        alt: 'hermEX Logo',
        src: 'img/logo.svg',
      },
      items: [
        {
          href: 'https://github.com/KilimcininKorOglu/hermEX/releases',
          label: `v${hermexVersion}`,
          position: 'right',
        },
        {
          type: 'localeDropdown',
          position: 'right',
        },
        {
          href: 'https://github.com/KilimcininKorOglu/hermEX',
          label: 'GitHub',
          position: 'right',
        },
      ],
    },
    footer: {
      style: 'dark',
      links: [
        {
          title: 'Getting Started',
          items: [
            {
              label: 'Overview',
              to: '/',
            },
            {
              label: 'Single-Node Installation',
              to: '/install',
            },
            {
              label: 'Multi-Node Installation',
              to: '/multi-node-install',
            },
            {
              label: 'Single-to-Multi Migration',
              to: '/single-to-multi-node-migration',
            },
            {
              label: 'Quick Exchange Setup',
              to: '/quick-exchange-setup',
            },
            {
              label: 'LDAP & AD Sync',
              to: '/ldap-and-ad-sync',
            },
            {
              label: 'OAuth2 & Modern Auth',
              to: '/oauth2-modern-auth',
            },
            {
              label: 'Web SSO (OIDC & SAML)',
              to: '/sso-oidc-saml',
            },
          ],
        },
        {
          title: 'Cluster & HA',
          items: [
            {
              label: 'Cluster Overview',
              to: '/cluster',
            },
            {
              label: 'Shared MariaDB Cluster',
              to: '/cluster/shared-mariadb-cluster',
            },
            {
              label: 'DNS Round-Robin',
              to: '/cluster/ingress-dns-round-robin',
            },
            {
              label: 'Stateless Edge Proxy',
              to: '/cluster/ingress-edge-proxy',
            },
            {
              label: 'L4 TCP Load Balancer',
              to: '/cluster/ingress-l4-load-balancer',
            },
            {
              label: 'HA & Rolling Updates',
              to: '/high-availability-and-rolling-updates',
            },
          ],
        },
        {
          title: 'Project',
          items: [
            {
              label: 'GitHub',
              href: 'https://github.com/KilimcininKorOglu/hermEX',
            },
            {
              label: 'Releases',
              href: 'https://github.com/KilimcininKorOglu/hermEX/releases',
            },
          ],
        },
      ],
      copyright: `Copyright © ${new Date().getFullYear()} hermEX Contributors.`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['bash', 'json', 'yaml', 'ini', 'sql'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
