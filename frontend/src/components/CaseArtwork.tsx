import { memo } from 'react'

// Decorative linework. The activity chart is rendered independently from case data.
export default memo(function CaseArtwork() {
  return (
    <svg className="case-art" aria-hidden="true" viewBox="0 0 740 210" fill="none">
      <defs>
        <linearGradient id="traceInk" x1="0" y1="0" x2=".8" y2="1">
          <stop stopColor="#27a3ff" />
          <stop offset=".44" stopColor="#75fff2" />
          <stop offset=".74" stopColor="#19eaca" />
          <stop offset="1" stopColor="#0984b7" />
        </linearGradient>
        <linearGradient id="traceWave">
          <stop stopColor="#0099ff" stopOpacity="0" />
          <stop offset=".37" stopColor="#178efa" />
          <stop offset=".69" stopColor="#32ffdc" />
          <stop offset="1" stopColor="#4285fa" />
        </linearGradient>
        <radialGradient id="traceField">
          <stop stopColor="#0b5666" />
          <stop offset=".52" stopColor="#062739" />
          <stop offset="1" stopColor="#03111f" stopOpacity="0" />
        </radialGradient>
        <pattern id="tracePoints" width="13" height="13" patternUnits="userSpaceOnUse">
          <circle cx="1" cy="1" r=".9" fill="#73eaff" opacity=".42" />
        </pattern>
        <clipPath id="printBoundary"><ellipse rx="52" ry="68" /></clipPath>
        <filter id="traceGlow" x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="3.5" />
        </filter>
        <g id="ridges" stroke="url(#traceInk)" strokeWidth="2.55" strokeLinecap="round">
          <path d="M-6 68 C10 42 -2 22 0 -9 M-12 64 C0 41 -6 20 -5 -10 C-5 -18 5 -17 5 -9 C4 25 15 40 1 68" />
          {Array.from({ length: 10 }, (_, i) => {
            const x = 10 + 5 * i, y = 13 + i * 5.8
            return <path key={i} pathLength="240"
              strokeDasharray={i % 3 === 0 ? '46 5 128 6 55' : i % 3 === 1 ? '86 7 132 4 11' : '18 5 157 5 55'}
              d={`M${-x-17} 69 C${-x+8} 46 ${-x-6} 14 ${-x} -12
                C${-x+3} ${-12-y*1.3} ${x-1} ${-12-y*1.4} ${x} -12
                C${x+2} 9 ${x-1} 33 ${x+23} 53`} />
          })}
          <path d="M8 66 Q15 54 13 37 M14 64 Q18 55 17 49 M20 60 L21 54 M28 58 Q23 52 21 47" />
        </g>
      </defs>
      <rect width="740" height="210" fill="url(#tracePoints)" opacity=".56" />
      <g stroke="url(#traceWave)" strokeWidth=".9">
        {Array.from({ length: 37 }, (_, i) => (
          <path key={i} opacity={.19 + i % 6 * .04}
            strokeDasharray={i % 5 ? '1.3 3.5' : undefined}
            d={`M0 ${138 + i * 2} C135 ${136 - i * 5} 235 ${225 - i * 2} 319 ${127 - i * 1.45}
              S525 ${27 + i * 5} 642 ${94 + i * 1.6} S760 ${210 - i * 6.5} 841 72`} />
        ))}
      </g>
      <g transform="translate(500 104)">
        <circle r="165" fill="url(#traceField)" />
        <g stroke="#39e1e0">
          <circle r="137" strokeDasharray="1 5" opacity=".47" />
          <circle r="112" opacity=".23" />
          <circle r="100" strokeWidth="4" strokeDasharray="1 6.854" opacity=".52" />
          <circle className="case-orbit" r="95" strokeWidth="1.4" strokeDasharray="95 54 9 83 26 85 65 55 9 116" opacity=".8" />
          <circle r="85" opacity=".32" />
          <path d="M-256 0h162M94 0H262M-161 -58h39l29 28h14M163 63h-45l-24 -24h-16" opacity=".36" />
          <path d="M-54 -55v-12h13M54 -55v-12H41M-54 55v12h13M54 55v12H41" strokeWidth="1.7" />
        </g>
        <g transform="rotate(19)" clipPath="url(#printBoundary)">
          <use href="#ridges" filter="url(#traceGlow)" opacity=".75" />
          <use href="#ridges" />
        </g>
        <path className="trace-scan" d="M-68 0H68" stroke="#94fff6" strokeWidth="1.2" />
        {[[115,0], [-112,0], [-161,-58], [163,63], [-228,32], [97,-96], [-71,63], [209,-34], [-312,-29]].map(([x,y], i) =>
          <g key={i} transform={`translate(${x} ${y})`} fill="#7cfff5">
            <circle r="6" filter="url(#traceGlow)" opacity=".78" />
            <circle r="2.4" /><circle r="5" fill="none" stroke="#54cdbc" opacity=".6" />
          </g>)}
      </g>
    </svg>
  )
})
