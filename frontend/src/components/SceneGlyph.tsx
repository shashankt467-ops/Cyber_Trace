import { useRef } from 'react'
import { useFrame } from '@react-three/fiber'
import { Edges } from '@react-three/drei/core/Edges.js'
import type { Group } from 'three'
import type { GraphNodeType } from '../types'
import { META } from './graphModel'

/** Each silhouette remains distinguishable without its color. */
export default function SceneGlyph({ type, moving }: { type: GraphNodeType; moving: boolean }) {
  const { color } = META[type]
  const body = useRef<Group>(null)
  useFrame(({ clock }) => {
    if (!body.current || !moving) return
    const t = clock.elapsedTime
    body.current.rotation.y = Math.sin(t * .5) * .24
    if (type === 'GAP_EVENT') body.current.scale.setScalar(1 + .09 * Math.sin(t * 3.5))
  })
  const surface = <meshStandardMaterial color={color} emissive={color} emissiveIntensity={.17}
    metalness={.45} roughness={.26} flatShading />
  const rim = <Edges color={color} threshold={16} />
  return (
    <group ref={body}>
      {type === 'Host' && <group rotation-y={-.53}>
        {[-.34, 0, .34].map(y => (
          <group key={y} position-y={y}>
            <mesh>
              <boxGeometry args={[1.04, .28, .92]} />
              <meshStandardMaterial color="#074461" roughness={.3} metalness={.55} />
              <Edges color={color} />
            </mesh>
            <mesh position={[.09, 0, .465]}>
              <boxGeometry args={[.65, .045, .012]} /><meshBasicMaterial color={color} />
            </mesh>
            <mesh position={[-.37, 0, .465]}>
              <sphereGeometry args={[.045, 10, 8]} /><meshBasicMaterial color="#baffff" />
            </mesh>
          </group>
        ))}
      </group>}
      {type === 'User' && <>
        <mesh>
          <sphereGeometry args={[.52, 40, 28]} />
          <meshStandardMaterial color="#0db589" emissive="#006d46" roughness={.22} metalness={.3} />
        </mesh>
        <mesh rotation={[1.25, .3, .2]}>
          <torusGeometry args={[.66, .018, 8, 48]} /><meshBasicMaterial color={color} />
        </mesh>
        <mesh><sphereGeometry args={[.533, 12, 9]} /><meshBasicMaterial wireframe transparent opacity={.28} color={color} /></mesh>
      </>}
      {type === 'Process' && <mesh rotation={[.12, .55, .1]}>
        <octahedronGeometry args={[.77]} />{surface}{rim}
      </mesh>}
      {type === 'File' && <group rotation={[.04, -.47, -.1]}>
        <mesh>
          <cylinderGeometry args={[.51, .51, 1.06, 6]} />{surface}{rim}
        </mesh>
        {[-.34, .34].map(y => <mesh key={y} position-y={y}>
          <cylinderGeometry args={[.525, .525, .07, 6]} /><meshBasicMaterial color="#536886" />
        </mesh>)}
      </group>}
      {type === 'Network' && <group rotation={[-.3, .53, .32]}>
        <mesh>
          <torusGeometry args={[.52, .135, 18, 52]} />
          <meshStandardMaterial emissive="#7631ca" color={color} metalness={.42} roughness={.25} />
        </mesh>
        <mesh>
          <torusGeometry args={[.76, .014, 8, 64]} /><meshBasicMaterial color={color} />
        </mesh>
        <mesh position-y={.76}>
          <sphereGeometry args={[.064]} /><meshBasicMaterial color="#eddbff" />
        </mesh>
      </group>}
      {type === 'GAP_EVENT' && <group scale={[.84, 1.22, .84]} rotation-y={.55}>
        <mesh>
          <octahedronGeometry args={[.71]} />
          <meshBasicMaterial color={color} transparent opacity={.12} depthWrite={false} />
          <Edges color={color} lineWidth={1.7} />
        </mesh>
        <mesh><octahedronGeometry args={[.3]} /><meshBasicMaterial color={color} wireframe /></mesh>
        <mesh><octahedronGeometry args={[.16]} /><meshBasicMaterial color="#ffe099" /></mesh>
      </group>}
    </group>
  )
}
