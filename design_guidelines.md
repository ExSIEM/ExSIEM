# SIEM Platform Design Guidelines

## Design Approach
**System-Based**: Inspired by enterprise monitoring platforms (Grafana, Datadog, Splunk) with Carbon Design System principles for data-heavy applications. Focus on information density, professional aesthetics, and operational efficiency for 24/7 SOC environments.

## Typography System
- **Primary Font**: Inter or IBM Plex Sans (professional, highly legible)
- **Monospace**: JetBrains Mono or IBM Plex Mono (logs, code, IP addresses)
- **Hierarchy**:
  - Dashboard titles: text-2xl font-semibold
  - Section headers: text-lg font-medium
  - Data labels: text-sm font-medium
  - Metric values: text-3xl font-bold
  - Body/descriptions: text-sm
  - Log entries/tables: text-xs font-mono

## Layout System
**Spacing Units**: Tailwind units of 2, 4, 6, and 8 (p-4, gap-6, mb-8)
- Consistent 6-8 unit gutters between major sections
- 4 unit internal component spacing
- 2 unit for tight data relationships

## Application Structure

### Navigation Architecture
**Persistent Left Sidebar** (w-64, fixed):
- Company logo/branding (h-16)
- Primary navigation with icons + labels
- Sections: Dashboard, Alerts, Logs, Analytics, Threats, Assets, Reports, Settings
- Status indicators (active alerts count badges)
- User profile at bottom with role indicator

**Top Bar** (h-14, fixed):
- Breadcrumb navigation
- Global search (expanded state w-96)
- Quick actions: Notifications bell with count badge, settings gear, user avatar dropdown
- Status indicators: System health dot, active incidents counter

### Dashboard Layouts

**Main Dashboard Grid**:
- 12-column responsive grid (grid-cols-12)
- Stat cards row: 4 cards spanning 3 columns each (col-span-3)
- Primary visualization: col-span-8
- Side panel (threat feed/recent alerts): col-span-4
- Full-width sections for tables and detailed analytics

**Stat Cards** (Critical metrics):
- Large metric value (text-3xl)
- Label (text-sm)
- Trend indicator with arrow icon + percentage change
- Sparkline micro-chart (optional per card)
- Subtle border treatment

### Component Library

**Data Tables**:
- Sticky header row with sorting indicators
- Row hover states
- Alternating subtle row backgrounds for readability
- Action dropdowns (ellipsis menu) in rightmost column
- Pagination controls at bottom
- Density toggle (compact/comfortable/spacious)
- Column visibility selector

**Charts & Visualizations**:
- Time-series line graphs for metrics over time
- Stacked bar charts for comparative data
- Donut charts for threat distribution
- Heat maps for geographic threat visualization
- Real-time stream graphs for live log monitoring
- All charts use consistent axis styling and grid lines

**Alert/Threat Cards**:
- Severity indicator (left border accent - critical/high/medium/low)
- Timestamp and source
- Alert title (text-base font-medium)
- Brief description
- Quick action buttons (Investigate, Acknowledge, Dismiss)
- Expandable details section

**Log Viewer**:
- Full-width monospace table
- Syntax highlighting for structured logs (JSON)
- Timestamp column (fixed width)
- Source/service column
- Log level badge
- Expandable rows for full message
- Filter sidebar with faceted search

**Filter Panels**:
- Collapsible sidebar (w-72)
- Grouped filter sections with headers
- Checkboxes for multi-select
- Date range picker
- Tag input for custom queries
- Active filter chips with remove option
- Clear all filters button

**Modal Dialogs**:
- Investigation detail modals (max-w-4xl)
- Configuration wizards (stepped progression)
- Confirmation dialogs (max-w-md, centered)
- Semi-transparent backdrop (backdrop-blur-sm)

**Forms & Inputs**:
- Label above input pattern
- Input groups for related fields
- Validation states with inline error messages
- Helper text below inputs (text-xs)
- Toggle switches for binary settings
- Multi-select dropdowns with search

### Specialized Sections

**Threat Intelligence Feed**:
- Real-time scrollable feed (fixed height with overflow-y-auto)
- Threat indicator cards (IP/domain/hash)
- Confidence score badges
- Source attribution
- Quick lookup actions

**Analytics Views**:
- Customizable dashboard builder
- Drag-and-drop widget placement
- Widget library panel
- Save/load dashboard presets
- Export data options

**Administration Settings**:
- Tabbed interface (Users, Integrations, Policies, System)
- Settings cards with clear sections
- User management table with role badges
- Integration status cards with connection health
- Audit log viewer

## Visual Patterns
- **Borders**: Subtle borders on cards (border)
- **Shadows**: Minimal elevation (shadow-sm on cards, shadow-lg on modals)
- **Corners**: Consistent rounded-lg for cards, rounded for inputs
- **Density**: Information-rich but not cluttered - strategic whitespace

## Animations (Minimal)
- Smooth transitions on hover states (transition-colors duration-150)
- Slide-in for sidebars/drawers
- Fade for modals
- NO distracting auto-scroll or flashy effects

## Images
**No hero images required** - this is an enterprise dashboard application, not a marketing page. All visual elements are data-driven (charts, graphs, tables).

## Accessibility
- High contrast ratios for text readability in dark theme
- Focus indicators on all interactive elements
- Keyboard navigation support
- Screen reader labels for icon-only buttons
- ARIA labels for complex data visualizations