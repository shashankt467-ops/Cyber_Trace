import { memo, useEffect, useRef, useState } from 'react'
import {
  Activity, Aperture, Bone, Check, ChevronRight, Droplets, FileOutput, FileSearch2,
  Fingerprint, GitFork, LampCeiling, Layers3, Menu, Monitor, Palette, ScanEye,
  ShieldAlert, Waves, X, type LucideIcon,
} from 'lucide-react'
import type { NavTab } from '../types'
import { count } from './Display'

export const destinations: { id: NavTab; label: string; outline: LucideIcon; color: string }[] = [
  { id: 'overview', label: 'Overview', outline: ScanEye, color: '#5af5dc' },
  { id: 'explorer', label: 'Log Explorer', outline: FileSearch2, color: '#60caff' },
  { id: 'graph', label: 'Attack Graph', outline: GitFork, color: '#b699ff' },
  { id: 'timeline', label: 'Timeline & Gaps', outline: Activity, color: '#ffbf64' },
  { id: 'correlations', label: 'Correlations', outline: ShieldAlert, color: '#ff7892' },
  { id: 'report', label: 'Report', outline: FileOutput, color: '#83b0ff' },
]

const finishes = [
  { key: 'liquid', name: 'Liquid Glass', icon: Droplets },
  { key: 'lens', name: 'Dark Neon Lens', icon: Aperture },
  { key: 'bones', name: 'Bones', icon: Bone },
  { key: 'waves', name: 'Neon Waves', icon: Waves },
  { key: 'spot', name: 'Spotlight', icon: LampCeiling },
  { key: 'float', name: 'Floating Buttons', icon: Layers3 },
] as const

const glyphSets = ['Duotone', 'Outline', 'Solid'] as const
type GlyphSet = typeof glyphSets[number]
type Destination = typeof destinations[number]

function Glyph({ item, set }: { item: Destination; set: GlyphSet }) {
  if (set === 'Outline') return <item.outline size={21} strokeWidth={1.75} aria-hidden="true" />
  const ink = set === 'Solid' ? '#061524' : 'currentColor'
  return (
    <svg className="nav-glyph" viewBox="0 0 24 24" width="22" height="22" fill="currentColor"
      stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" strokeLinecap="round"
      fillOpacity={set === 'Solid' ? 1 : .19} aria-hidden="true">
      {item.id === 'overview' && <>
        <rect x="3" y="3" width="7" height="10" rx="2" fillOpacity="1" />
        <rect x="14" y="3" width="7" height="6" rx="2" />
        <rect x="3" y="17" width="7" height="4" rx="1.5" />
        <rect x="14" y="13" width="7" height="8" rx="2" fillOpacity=".8" />
      </>}
      {item.id === 'explorer' && <>
        <rect x="3" y="3" width="16" height="17" rx="3" />
        <path d="M6.5 7h9M6.5 11h3m-3 4h1" stroke={ink} />
        <circle cx="15.6" cy="15" r="4.3" fill="#0c2036" fillOpacity="1" />
        <path d="m19 18.5 3 3" strokeWidth="2.6" />
      </>}
      {item.id === 'graph' && <>
        <path d="M12 5 5 18h14Z" />
        {[[12,5],[5,18],[19,18]].map(([x,y]) => <circle key={x} cx={x} cy={y} r="3" fillOpacity="1" />)}
      </>}
      {item.id === 'timeline' && <>
        <circle cx="12" cy="12" r="9" />
        <path d="M4 12h4l2.2-5 3.2 10 2.2-5H20" fill="none" stroke={ink} strokeWidth="2" />
      </>}
      {item.id === 'correlations' && <>
        <path d="M12 2.2 21 6v5q-.6 7.4-9 11-8.4-3.6-9-11V6Z" />
        <path d="M12 7v5.5m0 3v.1" stroke={ink} strokeWidth="2.6" />
      </>}
      {item.id === 'report' && <>
        <path d="M4 5Q4 3 6 3h8l6 6v10q0 2-2 2H6q-2 0-2-2Z" />
        <path d="M14 3v6h6M8 17v-3m4 3v-6m4 6v-2" stroke={ink} fill="none" strokeWidth="1.9" />
      </>}
    </svg>
  )
}

// Persist appearance only, never case information or credentials.
function usePreference<T extends string>(key: string, choices: readonly T[]) {
  const [value, update] = useState<T>(() => {
    try { return choices.find(option => option === localStorage.getItem(key)) ?? choices[0] }
    catch { return choices[0] }
  })
  function choose(next: T) {
    update(next)
    try { localStorage.setItem(key, next) } catch { /* Session-only in restricted browsers. */ }
  }
  return [value, choose] as const
}

const Ribbons = memo(function Ribbons() {
  return <svg className="nav-ribbons" aria-hidden="true" viewBox="0 0 280 160" preserveAspectRatio="none" fill="none">
    <defs>
      <linearGradient id="nav-silk" x1="0" y1="0" x2="1" y2="0">
        <stop stopColor="var(--ribbon-a)" /><stop offset=".48" stopColor="var(--ribbon-b)" />
        <stop offset="1" stopColor="var(--ribbon-c)" />
      </linearGradient>
    </defs>
    {[0, 1].map(group => <g key={group} stroke="url(#nav-silk)">
      {Array.from({length: 22}, (_, i) => <path key={i}
        opacity={.09 + .02 * (21 - i)} strokeWidth={i === 0 ? 1.6 : .7}
        d={group === 0 ? `M-32 ${45+i*2}C70 ${-9+i*6} 135 ${210-i*6} 312 ${34+i*1.7}` :
          `M-32 ${139-i*3}C83 ${142-i*6} 135 ${-71+i*5} 312 ${110-i}`} />)}
    </g>)}
  </svg>
})

interface Props {
  tab: NavTab
  onNavigate: (tab: NavTab) => void
  gaps?: number
  findings?: number
  preview: boolean
}

export default function Navigation({ tab, onNavigate, gaps, findings, preview }: Props) {
  const [expanded, setExpanded] = useState(false)
  const [finish, chooseFinish] = usePreference('ct_navigation_style', finishes.map(f => f.key))
  const [icons, chooseIcons] = usePreference('ct_navigation_icons', glyphSets)
  const current = finishes.find(option => option.key === finish)!
  const dialog = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    setExpanded(false)
  }, [tab])

  return <aside className="sidebar" data-open={expanded} data-finish={finish}>
    <div className="brand">
      <Fingerprint size={34} strokeWidth={1.8} />
      <span>Cyber<span>Trace</span></span>
      <button className="brush icon-button" type="button" title="Menu style" aria-label="Menu style"
        aria-haspopup="dialog" onClick={() => dialog.current?.showModal()}><Palette size={19} /></button>
      <button type="button" className="menu-toggle icon-button" aria-label="Navigation labels" aria-expanded={expanded}
        aria-controls="investigation-nav" onClick={() => setExpanded(!expanded)}>{expanded ? <X /> : <Menu />}</button>
    </div>
    <div className="nav-label eyebrow">Investigation</div>
    <nav aria-label="Investigation" id="investigation-nav">
      {destinations.map(item => {
        const n = item.id === 'timeline' ? gaps : item.id === 'correlations' ? findings : undefined
        return <button key={item.id} type="button" title={item.label}
          style={{ '--ink': item.color } as React.CSSProperties}
          onClick={() => { setExpanded(false); onNavigate(item.id) }}
          aria-current={tab === item.id ? 'page' : undefined}>
          <span className="nav-emblem"><Glyph item={item} set={icons} /></span>
          <span className="nav-text">{item.label}</span>
          {!!n && <b>{count(n)}</b>}
        </button>
      })}
    </nav>
    <div className="nav-base">
      {finish === 'waves' && <Ribbons />}
      <button type="button" className="style-chip" aria-label="Menu style" aria-haspopup="dialog"
        onClick={() => dialog.current?.showModal()}>
        <current.icon size={18} /><span>Appearance</span><ChevronRight size={15} />
      </button>
      <div className="local">
        <Monitor size={17} /><div>{preview ? 'Synthetic demo' : 'Offline workspace'}</div>
      </div>
    </div>
    <dialog ref={dialog} aria-labelledby="finish-title" className="finish-dialog"
      onClick={event => { if (event.target === event.currentTarget) dialog.current?.close() }}>
      <div className="finish-body">
        <div className="finish-heading"><Palette size={21} /><h2 id="finish-title">Menu style</h2>
          <button className="icon-button ml-auto" aria-label="Close menu style" onClick={() => dialog.current?.close()}>
            <X size={19} />
          </button>
        </div>
        <div className="finish-grid">
          {finishes.map(({key, name, icon: Icon}) =>
            <button type="button" key={key} data-sample={key} onClick={() => chooseFinish(key)} aria-pressed={key === finish}>
              <span className="finish-mini"><Icon size={23} /></span>
              <span>{name}</span>
              {key === finish && <Check size={15} className="picked" />}
            </button>)}
        </div>
        <h3>Menu icons</h3>
        <div className="glyph-grid">
          {glyphSets.map(style => <button key={style} aria-pressed={style === icons} onClick={() => chooseIcons(style)}>
            <span>{destinations.slice(0, 3).map(item => <Glyph key={item.id} item={item} set={style} />)}</span>
            {style}
          </button>)}
        </div>
        <button className="btn primary" onClick={() => dialog.current?.close()}>Done</button>
      </div>
    </dialog>
  </aside>
}
