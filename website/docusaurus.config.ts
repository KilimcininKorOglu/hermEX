import {themes as prismThemes} from 'prism-react-renderer';
import type {Config} from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

const config: Config = {
  title: 'hermEX Docs',
  tagline: 'Modular, native Microsoft Exchange Server replacement in Go',
  favicon: 'img/favicon.svg',

  url: 'https://kilimcininkoroglu.github.io',
  baseUrl: '/hermEX/',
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

  presets: [
    [
      'classic',
      {
        docs: {
          path: '../docs',
          routeBasePath: '/',
          sidebarPath: './sidebars.ts',
          editUrl: ({locale, docPath}) =>
            locale === 'tr'
              ? `https://github.com/KilimcininKorOglu/hermEX/edit/main/website/i18n/tr/docusaurus-plugin-content-docs/current/${docPath}`
              : `https://github.com/KilimcininKorOglu/hermEX/edit/main/docs/${docPath}`,
          lastVersion: 'current',
          versions: {
            current: {
              label: 'v0.4.5',
            },
          },
        },
        blog: false,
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
          type: 'docsVersionDropdown',
          position: 'right',
          dropdownActiveClassDisabled: true,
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
          title: 'Documentation',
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
              label: 'Quick Exchange Setup',
              to: '/quick-exchange-setup',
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
      copyright: `Copyright © ${new Date().getFullYear()} hermEX Contributors. Built with Docusaurus.`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['bash', 'json', 'yaml', 'ini'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
