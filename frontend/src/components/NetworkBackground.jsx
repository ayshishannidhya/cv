import { useEffect, useRef } from 'react';

/**
 * Interactive dark network mesh background with animated electric current pulses
 * traveling along connections and subtle reactive arcs near the cursor.
 */
export default function NetworkBackground() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animationFrameId;
    let width = window.innerWidth;
    let height = window.innerHeight;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const mouse = { x: -9999, y: -9999, active: false };

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = width * dpr;
      canvas.height = height * dpr;
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();

    // Generate well-spaced nodes across viewport
    const nodeCount = Math.min(72, Math.max(36, Math.floor((width * height) / 24000)));
    const maxDist = 175;
    const cursorRadius = 210;

    const nodes = Array.from({ length: nodeCount }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.22,
      vy: (Math.random() - 0.5) * 0.22,
      radius: Math.random() * 1.1 + 1.1,
    }));

    // Active electric pulses traveling between connected nodes
    const pulses = [];
    const maxPulses = 16;

    const spawnPulse = () => {
      if (pulses.length >= maxPulses) return;
      const startIdx = Math.floor(Math.random() * nodes.length);
      const startNode = nodes[startIdx];
      // Find a connected neighbor
      const neighbors = [];
      for (let j = 0; j < nodes.length; j++) {
        if (j === startIdx) continue;
        const dx = nodes[j].x - startNode.x;
        const dy = nodes[j].y - startNode.y;
        const dist = Math.hypot(dx, dy);
        if (dist < maxDist) neighbors.push(j);
      }
      if (neighbors.length === 0) return;
      const endIdx = neighbors[Math.floor(Math.random() * neighbors.length)];
      pulses.push({
        from: startIdx,
        to: endIdx,
        t: 0,
        speed: 0.012 + Math.random() * 0.014,
      });
    };

    const handleMouseMove = (e) => {
      mouse.x = e.clientX;
      mouse.y = e.clientY;
      mouse.active = true;
    };

    const handleMouseLeave = () => {
      mouse.active = false;
    };

    window.addEventListener('resize', resize);
    window.addEventListener('mousemove', handleMouseMove, { passive: true });
    window.addEventListener('mouseleave', handleMouseLeave);

    let frameCount = 0;

    const render = () => {
      frameCount++;
      ctx.clearRect(0, 0, width, height);

      // Subtle radial vignette around center so login card stays ultra-sharp
      const centerGrad = ctx.createRadialGradient(
        width * 0.5,
        height * 0.5,
        60,
        width * 0.5,
        height * 0.5,
        Math.max(width, height) * 0.65
      );
      centerGrad.addColorStop(0, 'rgba(91, 140, 255, 0.035)');
      centerGrad.addColorStop(0.5, 'rgba(8, 9, 11, 0)');
      centerGrad.addColorStop(1, 'rgba(4, 5, 7, 0.55)');
      ctx.fillStyle = centerGrad;
      ctx.fillRect(0, 0, width, height);

      // Update node positions
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        n.x += n.vx;
        n.y += n.vy;

        if (n.x < 0 || n.x > width) n.vx *= -1;
        if (n.y < 0 || n.y > height) n.vy *= -1;
        n.x = Math.max(0, Math.min(width, n.x));
        n.y = Math.max(0, Math.min(height, n.y));
      }

      // Draw edges + subtle cursor-reactive curved arcs
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const aMouseDist = mouse.active ? Math.hypot(a.x - mouse.x, a.y - mouse.y) : Infinity;

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist = Math.hypot(dx, dy);

          if (dist < maxDist) {
            const baseAlpha = (1 - dist / maxDist) * 0.14;
            const midX = (a.x + b.x) * 0.5;
            const midY = (a.y + b.y) * 0.5;
            const midMouseDist = mouse.active ? Math.hypot(midX - mouse.x, midY - mouse.y) : Infinity;
            const proximity = mouse.active ? Math.max(0, 1 - midMouseDist / cursorRadius) : 0;

            ctx.beginPath();
            ctx.moveTo(a.x, a.y);

            if (proximity > 0.05) {
              // Subtle reactive arc bending slightly away/around cursor
              const angleToCursor = Math.atan2(midY - mouse.y, midX - mouse.x);
              const bend = proximity * 16;
              const ctrlX = midX + Math.cos(angleToCursor) * bend;
              const ctrlY = midY + Math.sin(angleToCursor) * bend;
              ctx.quadraticCurveTo(ctrlX, ctrlY, b.x, b.y);
              ctx.strokeStyle = `rgba(91, 140, 255, ${(baseAlpha + proximity * 0.24).toFixed(3)})`;
              ctx.lineWidth = 0.75 + proximity * 0.6;
            } else {
              ctx.lineTo(b.x, b.y);
              ctx.strokeStyle = `rgba(148, 163, 184, ${baseAlpha.toFixed(3)})`;
              ctx.lineWidth = 0.7;
            }
            ctx.stroke();
          }
        }

        // Reactive arc from nearby nodes toward cursor ring
        if (mouse.active && aMouseDist < cursorRadius * 0.78) {
          const strength = 1 - aMouseDist / (cursorRadius * 0.78);
          const midX = (a.x + mouse.x) * 0.5;
          const midY = (a.y + mouse.y) * 0.5;
          const perpX = -(mouse.y - a.y) * 0.14;
          const perpY = (mouse.x - a.x) * 0.14;

          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.quadraticCurveTo(midX + perpX, midY + perpY, mouse.x, mouse.y);
          ctx.strokeStyle = `rgba(91, 140, 255, ${(strength * 0.22).toFixed(3)})`;
          ctx.lineWidth = 0.8;
          ctx.stroke();
        }
      }

      // Spawn & render electric current pulses along network edges
      if (frameCount % 14 === 0) {
        spawnPulse();
      }

      for (let p = pulses.length - 1; p >= 0; p--) {
        const pulse = pulses[p];
        pulse.t += pulse.speed;
        if (pulse.t >= 1) {
          pulses.splice(p, 1);
          continue;
        }

        const a = nodes[pulse.from];
        const b = nodes[pulse.to];
        const dist = Math.hypot(b.x - a.x, b.y - a.y);
        if (dist > maxDist * 1.25) {
          pulses.splice(p, 1);
          continue;
        }

        const headT = pulse.t;
        const tailT = Math.max(0, pulse.t - 0.28);

        const hx = a.x + (b.x - a.x) * headT;
        const hy = a.y + (b.y - a.y) * headT;
        const tx = a.x + (b.x - a.x) * tailT;
        const ty = a.y + (b.y - a.y) * tailT;

        const grad = ctx.createLinearGradient(tx, ty, hx, hy);
        grad.addColorStop(0, 'rgba(91, 140, 255, 0)');
        grad.addColorStop(0.65, 'rgba(91, 140, 255, 0.55)');
        grad.addColorStop(1, 'rgba(186, 212, 255, 0.95)');

        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(hx, hy);
        ctx.strokeStyle = grad;
        ctx.lineWidth = 1.5;
        ctx.stroke();

        // Crisp electric head node
        ctx.beginPath();
        ctx.arc(hx, hy, 1.7, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(210, 228, 255, 0.95)';
        ctx.fill();
      }

      // Draw network nodes
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        const dMouse = mouse.active ? Math.hypot(n.x - mouse.x, n.y - mouse.y) : Infinity;
        const prox = mouse.active ? Math.max(0, 1 - dMouse / cursorRadius) : 0;

        ctx.beginPath();
        ctx.arc(n.x, n.y, n.radius + prox * 0.9, 0, Math.PI * 2);
        ctx.fillStyle =
          prox > 0.1
            ? `rgba(128, 168, 255, ${(0.3 + prox * 0.6).toFixed(3)})`
            : 'rgba(148, 163, 184, 0.28)';
        ctx.fill();
      }

      // Subtle cursor aura ring
      if (mouse.active) {
        const aura = ctx.createRadialGradient(mouse.x, mouse.y, 0, mouse.x, mouse.y, 140);
        aura.addColorStop(0, 'rgba(91, 140, 255, 0.08)');
        aura.addColorStop(1, 'rgba(91, 140, 255, 0)');
        ctx.fillStyle = aura;
        ctx.beginPath();
        ctx.arc(mouse.x, mouse.y, 140, 0, Math.PI * 2);
        ctx.fill();
      }

      animationFrameId = requestAnimationFrame(render);
    };

    animationFrameId = requestAnimationFrame(render);

    return () => {
      cancelAnimationFrame(animationFrameId);
      window.removeEventListener('resize', resize);
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseleave', handleMouseLeave);
    };
  }, []);

  return <canvas ref={canvasRef} className="network-bg-canvas" aria-hidden="true" />;
}
