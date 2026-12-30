import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ComponentRef } from 'react'
import { Canvas, useFrame, useThree } from '@react-three/fiber'
import { OrbitControls } from '@react-three/drei/core/OrbitControls.js'
import { Grid } from '@react-three/drei/core/Grid.js'
import { Html } from '@react-three/drei/web/Html.js'
import { Focus, Pause, Play, Tags } from 'lucide-react'
import {
  AdditiveBlending, CanvasTexture, Group, MathUtils, QuadraticBezierCurve3, Quaternion,
  Vector3, type Texture,
} from 'three'
import { META, type SceneLink, type SceneProps, type SpatialNode } from './graphModel'
import SceneGlyph from './SceneGlyph'

// This disconnected legend has no event IDs, links or evidence.
const guide: SpatialNode[] = (Object.keys(META) as SpatialNode['type'][]).map((type, i) => ({
  type, id: type, label: type, column: (i % 3) * 1.35, row: Math.floor(i / 3) * 1.25,
}))

function positions(nodes: SpatialNode[]) {
  const width = Math.max(...nodes.map(n => n.column))
  const height = Math.max(...nodes.map(n => n.row))
  const points = new Map<string, Vector3>()
  for (const node of nodes) {
    const r = node.row - height / 2
    const depth = Math.sin(node.column * 2.2) * .8
    points.set(node.id, new Vector3((node.column - width / 2) * 4.4, -.94 * r + .56 + depth * .45, r * 3.35 + depth))
  }
  return points
}

function glowTexture() {
  const canvas = document.createElement('canvas')
  canvas.width = canvas.height = 96
  const ctx = canvas.getContext('2d')!
  const fill = ctx.createRadialGradient(48, 48, 0, 48, 48, 48)
  fill.addColorStop(0, 'white')
  fill.addColorStop(.28, 'rgba(255,255,255,.47)')
  fill.addColorStop(.6, 'rgba(255,255,255,.1)')
  fill.addColorStop(1, 'rgba(255,255,255,0)')
  ctx.fillStyle = fill
  ctx.fillRect(0, 0, 96, 96)
  return new CanvasTexture(canvas)
}

function Halo({ texture, color, size }: { texture: Texture; color: string; size: number }) {
  return (
    <sprite scale={[size, size, 1]} raycast={() => {}}>
      <spriteMaterial map={texture} color={color} transparent opacity={.68} blending={AdditiveBlending} depthWrite={false} />
    </sprite>
  )
}

function Stream({ from, to, link, texture, moving, selected, onLink }: {
  from: Vector3; to: Vector3; link: SceneLink; texture: Texture; moving: boolean; selected: boolean
  onLink: SceneProps['onLink']
}) {
  const [hover, setHover] = useState(false)
  const particles = useRef<Group>(null)
  const curve = useMemo(() => {
    const mid = from.clone().lerp(to, .5)
    mid.y += Math.min(1.55, from.distanceTo(to) * .18)
    mid.z -= .3
    return new QuadraticBezierCurve3(from, mid, to)
  }, [from, to])
  const direction = useMemo(() => new Quaternion().setFromUnitVectors(
    new Vector3(0, 1, 0), curve.getTangentAt(.67),
  ), [curve])
  const color = hover || selected ? '#efffff' : link.color
  const amount = Math.max(1, Math.ceil(curve.getLength() / 5))
  useFrame(({ clock }) => {
    if (!moving || !particles.current) return
    particles.current.children.forEach((point, i) => {
      curve.getPointAt(((i + clock.elapsedTime * .55) / amount) % 1, point.position)
    })
  })

  return (
    <group>
      <mesh>
        <tubeGeometry args={[curve, 28, hover || selected ? .04 : .021, 6, false]} />
        <meshBasicMaterial color={color} />
      </mesh>
      <mesh>
        <tubeGeometry args={[curve, 28, .084, 6, false]} />
        <meshBasicMaterial color={color} transparent opacity={.12} blending={AdditiveBlending} depthWrite={false} />
      </mesh>
      <mesh position={curve.getPointAt(.67)} quaternion={direction}>
        <coneGeometry args={[.118, .29, 8]} /><meshBasicMaterial color={color} />
      </mesh>
      <group ref={particles}>
        {Array.from({ length: amount }, (_, i) =>
          <group key={i} position={curve.getPointAt((i + .4) / amount)}>
            <mesh><sphereGeometry args={[.061, 8, 6]} /><meshBasicMaterial color="white" /></mesh>
            <Halo texture={texture} color={color} size={.8} />
          </group>)}
      </group>
      {/* A wider, invisible target lets analysts pick the thin light trail. */}
      <mesh onPointerOver={e => { e.stopPropagation(); setHover(true) }} onPointerOut={() => setHover(false)}
        onClick={e => { e.stopPropagation(); if (e.delta < 5) onLink(link.items) }}>
        <tubeGeometry args={[curve, 24, .22, 6, false]} />
        <meshBasicMaterial visible={false} />
      </mesh>
    </group>
  )
}

const fov = 38
const inclination = .52
function CameraRig({ points, reset, onUnavailable }: {
  points: Map<string, Vector3>; reset: number; onUnavailable: () => void
}) {
  const controls = useRef<ComponentRef<typeof OrbitControls>>(null)
  const { camera, size, gl } = useThree()
  useEffect(() => {
    const canvas = gl.domElement
    canvas.addEventListener('webglcontextlost', onUnavailable)
    return () => canvas.removeEventListener('webglcontextlost', onUnavailable)
  }, [gl, onUnavailable])
  useLayoutEffect(() => {
    // Fit the actual projected bounds, leaving room for labels and the toolbar.
    const slope = Math.tan(MathUtils.degToRad(fov / 2))
    const view = new Vector3(0, Math.sin(inclination), Math.cos(inclination))
    const up = new Vector3(0, view.z, -view.y)
    let distance = 10
    for (const p of points.values()) {
      const span = Math.max((Math.abs(p.x) + 2.35) * size.height / size.width, Math.abs(up.dot(p)) + 2.45)
      distance = Math.max(distance, view.dot(p) + span / slope)
    }
    camera.position.copy(view.multiplyScalar(distance))
    camera.lookAt(0, 0, 0)
    if (controls.current) {
      controls.current.target.set(0, 0, 0)
      controls.current.maxDistance = distance * 3
      controls.current.update()
    }
  }, [points, camera, reset, size.width, size.height])
  return <OrbitControls ref={controls} makeDefault enablePan enableZoom enableDamping dampingFactor={.14}
    minDistance={2.8} maxPolarAngle={Math.PI * .49} />
}

function Scene({ nodes, links, selected, onNode, onLink, onUnavailable, reset, moving, labels }: SceneProps & {
  reset: number; moving: boolean; labels: boolean
}) {
  const [hover, setHover] = useState('')
  const items = nodes.length ? nodes : guide
  const points = useMemo(() => positions(items), [items])
  const texture = useMemo(glowTexture, [])
  useEffect(() => () => texture.dispose(), [texture])
  const floor = Math.min(...Array.from(points.values(), p => p.y)) - 1.65
  const stars = useMemo(() => {
    const coords = new Float32Array(1500)
    let seed = 7
    for (let i = 0; i < coords.length; i++) {
      seed = (seed * 16807) % 2147483647
      coords[i] = (seed / 2147483647 - .5) * 65
    }
    return coords
  }, [])
  return (
    <>
      <CameraRig points={points} reset={reset} onUnavailable={onUnavailable} />
      <fog attach="fog" args={['#07111e', 25, 85]} />
      <hemisphereLight intensity={1.6} color="#e7f6ff" groundColor="#36496e" />
      <directionalLight position={[4, 9, 4]} intensity={3.7} />
      <directionalLight position={[-5, 2, -6]} intensity={3.1} color="#72cbff" />
      <points>
        <bufferGeometry><bufferAttribute attach="attributes-position" args={[stars, 3]} /></bufferGeometry>
        <pointsMaterial size={.052} color="#91d9ff" transparent opacity={.65} />
      </points>
      <Grid position-y={floor} args={[100, 100]} cellSize={1.5} sectionSize={6}
        cellColor="#1b435f" sectionColor="#235579" fadeFrom={0} fadeDistance={40}
        sectionThickness={.85} cellThickness={.62} fadeStrength={1.6} />
      {links.map(link => {
        const edge = link.items[0]
        const from = points.get(edge.source), to = points.get(edge.target)
        return from && to && <Stream key={edge.id} from={from} to={to} link={link} texture={texture}
          moving={moving} selected={edge.id === selected} onLink={onLink} />
      })}
      {items.map(n => {
        const p = points.get(n.id)!
        const color = META[n.type].color
        const focused = hover === n.id || selected === n.id
        return (
          <group key={n.id} position={p}>
            <Halo texture={texture} color={color} size={focused ? 4.6 : 3.15} />
            <group scale={focused ? 1.15 : 1}><SceneGlyph type={n.type} moving={moving} /></group>
            <mesh onPointerOver={e => { e.stopPropagation(); setHover(n.id) }} onPointerOut={() => setHover('')}
              onClick={e => { e.stopPropagation(); if (e.delta < 5) onNode(n.id) }}>
              <sphereGeometry args={[.84, 12, 10]} /><meshBasicMaterial visible={false} />
            </mesh>
            {(labels || focused) && <Html center position={[0, -.94, 0]} zIndexRange={[4, 1]}>
              <button className="scene-label" title={n.label} style={{ color }} data-active={focused}
                disabled={!nodes.length} onClick={e => { e.stopPropagation(); onNode(n.id) }}>
                {n.type === 'GAP_EVENT' ? n.label.split(' (')[0] : n.label}
              </button>
            </Html>}
          </group>
        )
      })}
    </>
  )
}

// Fiber configures the renderer asynchronously. Detect a disabled WebGL driver
// before it can reject setup outside React's error boundary.
function supportsWebGL() {
  const context = document.createElement('canvas').getContext('webgl2')
  if (!context) return false
  context.getExtension('WEBGL_lose_context')?.loseContext()
  return true
}

export default function AttackScene(props: SceneProps) {
  const [supported] = useState(supportsWebGL)
  const { onUnavailable } = props
  useEffect(() => {
    if (!supported) onUnavailable()
  }, [supported, onUnavailable])
  const [reset, setReset] = useState(0)
  const [moving, setMoving] = useState(() => !matchMedia('(prefers-reduced-motion: reduce)').matches)
  const [labels, setLabels] = useState(true)
  if (!supported) return null
  return (
    <div className="scene">
      <Canvas camera={{ fov, position: [0, 10, 20], far: 3000 }} dpr={[1, 1.6]}
        gl={{ antialias: true, alpha: true }}
        onPointerMissed={e => { if (e.target instanceof HTMLCanvasElement) props.onClear() }}
        frameloop={moving ? 'always' : 'demand'}>
        <Scene {...props} reset={reset} moving={moving} labels={labels} />
      </Canvas>
      {!props.nodes.length && <div className="guide-note">3D node guide · Load a case to see evidence links</div>}
      <div className="scene-tools">
        <button className="icon-button" aria-label="Fit graph" title="Fit graph" onClick={() => setReset(reset + 1)}><Focus size={17} /></button>
        <button className="icon-button" aria-label="Show labels" title="Show labels" aria-pressed={labels}
          onClick={() => setLabels(!labels)}><Tags size={17} /></button>
        <button className="icon-button" aria-label={moving ? 'Pause motion' : 'Resume motion'} title={moving ? 'Pause motion' : 'Resume motion'}
          onClick={() => setMoving(!moving)}>{moving ? <Pause size={16} /> : <Play size={16} />}</button>
      </div>
      <div className="scene-help">Drag to orbit · Right-drag to pan · Scroll to zoom</div>
    </div>
  )
}
