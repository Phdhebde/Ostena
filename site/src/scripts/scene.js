// The 3D scenes of the site. One object everywhere: a door, with the symbol in relief
// and the bar of the logo as its opening. One world per page, named by data-world.
// The loop stops as soon as the stage leaves the screen.
import * as T from "three";
import { tr } from "./lang.js";
const $ = (s, r = document) => r.querySelector(s),
    $$ = (s, r = document) => [...r.querySelectorAll(s)];
const calm = matchMedia("(prefers-reduced-motion: reduce)");
const clamp = (x, a = 0, b = 1) => Math.min(b, Math.max(a, x)),
    ss = (a, b, x) => {
        x = clamp((x - a) / (b - a));
        return x * x * (3 - 2 * x);
    },
    mix = (a, b, t) => a + (b - a) * t;
const FLOOR = -1.5,
    TOP = 1.66,
    WID = 2.7,
    THK = 0.34,
    BX = "#8C1D40";
let R,
    C,
    env,
    W = 1,
    H = 1,
    small = false,
    ratio = 0,
    cv,
    G = {};

/* ---------- the door ---------- */
function capsule(P, w, y0, y1) {
    const s = new P(),
        r = w / 2;
    s.moveTo(-r, y0 + r);
    s.absarc(0, y0 + r, r, Math.PI, Math.PI * 2, false);
    s.lineTo(r, y1 - r);
    s.absarc(0, y1 - r, r, 0, Math.PI, false);
    s.lineTo(-r, y0 + r);
    return s;
}
function plate(w, y0, y1, r) {
    const s = new T.Shape(),
        x = w / 2;
    s.moveTo(-x + r, y0);
    s.lineTo(x - r, y0);
    s.quadraticCurveTo(x, y0, x, y0 + r);
    s.lineTo(x, y1 - r);
    s.quadraticCurveTo(x, y1, x - r, y1);
    s.lineTo(-x + r, y1);
    s.quadraticCurveTo(-x, y1, -x, y1 - r);
    s.lineTo(-x, y0 + r);
    s.quadraticCurveTo(-x, y0, -x + r, y0);
    return s;
}
function geos() {
    const gap = Math.atan2(19.08, 30.53),
        tube = 5 / 36,
        ext = (s, d, b = 0.035) => {
            const g = new T.ExtrudeGeometry(s, {
                depth: d - 2 * b,
                bevelEnabled: true,
                bevelSize: b,
                bevelThickness: b,
                bevelSegments: 4,
                curveSegments: 22,
            });
            g.translate(0, 0, -d / 2 + b);
            return g;
        };
    const slab = plate(WID - 0.07, FLOOR + 0.035, TOP - 0.035, 0.16);
    slab.holes.push(capsule(T.Path, 0.44, -1.4, -0.2));
    const lip = capsule(T.Shape, 0.4, -1.38, -0.22);
    lip.holes.push(capsule(T.Path, 0.3, -1.33, -0.27));
    const arc = new T.TorusGeometry(1, tube, 26, 120, Math.PI * 2 - 2 * gap);
    arc.rotateZ(-Math.PI / 2 + gap);
    arc.scale(1, 1, 0.62);
    const cap = new T.SphereGeometry(tube, 20, 14);
    cap.scale(1, 1, 0.62);
    Object.assign(G, {
        gap,
        slab: ext(slab, THK),
        lip: ext(lip, THK + 0.05, 0.012),
        arc,
        cap,
        text: new T.PlaneGeometry(2.3, 0.3),
    });
    const frame = plate(WID + 0.16, FLOOR, TOP + 0.08, 0.2);
    frame.holes.push(plate(WID - 0.12, FLOOR + 0.14, TOP - 0.06, 0.12));
    G.frame = ext(frame, 0.16, 0.02);
    const thin = plate(WID - 0.07, FLOOR + 0.035, TOP - 0.035, 0.16);
    thin.holes.push(capsule(T.Path, 0.44, -1.4, -0.2));
    G.thin = ext(thin, 0.09, 0.015);
}
function label(t, col = "#5A1129", size = 62) {
    const k = document.createElement("canvas");
    k.width = 1024;
    k.height = 134;
    const x = k.getContext("2d"),
        tx = new T.CanvasTexture(k);
    tx.colorSpace = T.SRGBColorSpace;
    tx.anisotropy = 8;
    const put = () => {
        x.clearRect(0, 0, 1024, 134);
        x.font = `600 ${size}px "JetBrains Mono",monospace`;
        x.fillStyle = col;
        x.textAlign = "center";
        x.textBaseline = "middle";
        x.fillText(t, 512, 70);
        tx.needsUpdate = true;
    };
    put();
    document.fonts
        ?.load('600 62px "JetBrains Mono"')
        .then(() => {
            put();
            wake();
        })
        .catch(() => {});
    return new T.MeshBasicMaterial({
        map: tx,
        transparent: true,
        depthWrite: false,
        polygonOffset: true,
        polygonOffsetFactor: -2,
    });
}
const ceramic = (c, o = {}) =>
    new T.MeshPhysicalMaterial({ color: c, roughness: 0.42, clearcoat: 0.5, clearcoatRoughness: 0.25, ...o });
function door(text, { body = "#FFF7F2", ring = BX, size } = {}) {
    const g = new T.Group(),
        inn = new T.Group();
    g.position.y = FLOOR;
    inn.position.y = -FLOOR;
    g.add(inn);
    const mb = ceramic(body),
        mr = ceramic(ring, { roughness: 0.3 }),
        ml = ceramic("#F4A3BB", { emissive: "#FF5C8A", emissiveIntensity: 1.1, roughness: 0.4 });
    const add = (geo, m, x = 0, y = 0, z = 0) => {
        const e = new T.Mesh(geo, m);
        e.position.set(x, y, z);
        e.castShadow = e.receiveShadow = true;
        inn.add(e);
        return e;
    };
    add(G.slab, mb);
    const lip = add(G.lip, ml);
    lip.castShadow = false;
    for (const s of [1])
        [
            add(G.arc, mr, 0, 0.02, (THK / 2) * s),
            add(G.cap, mr, Math.sin(G.gap), 0.02 - Math.cos(G.gap), (THK / 2) * s),
            add(G.cap, mr, -Math.sin(G.gap), 0.02 - Math.cos(G.gap), (THK / 2) * s),
        ].forEach((e) => (e.castShadow = false));
    if (text) {
        const t = add(G.text, label(text, "#5A1129", size), 0, 1.4, THK / 2 + 0.006);
        t.castShadow = t.receiveShadow = false;
    }
    return { g, inn, body: mb, ring: mr, lamp: ml };
}
let haloT;
function halo(S, x, z, w = 2.4, d = 2.2) {
    if (!haloT) {
        const k = document.createElement("canvas");
        k.width = k.height = 128;
        const c = k.getContext("2d"),
            q = c.createRadialGradient(64, 64, 0, 64, 64, 64);
        q.addColorStop(0, "rgba(255,120,160,.8)");
        q.addColorStop(0.35, "rgba(224,72,111,.26)");
        q.addColorStop(1, "rgba(224,72,111,0)");
        c.fillStyle = q;
        c.fillRect(0, 0, 128, 128);
        haloT = new T.CanvasTexture(k);
    }
    const m = new T.Mesh(
        new T.PlaneGeometry(w, d),
        new T.MeshBasicMaterial({
            map: haloT,
            transparent: true,
            blending: T.AdditiveBlending,
            depthWrite: false,
        }),
    );
    m.rotation.x = -Math.PI / 2;
    m.position.set(x, FLOOR + 0.006, z);
    S.add(m);
    return m;
}
function world(
    fog,
    shadow = "#24040F",
    op = 0.5,
    sun = 2.4,
    hemi = ["#FFE9E4", "#7A1838", 0.75],
    spread = 14,
) {
    const S = new T.Scene();
    if (fog) S.fog = new T.Fog(fog, 9, 40);
    S.environment = env;
    S.environmentIntensity = 0.6;
    S.add(new T.HemisphereLight(...hemi));
    const key = new T.DirectionalLight("#FFF3EA", sun);
    key.castShadow = true;
    key.shadow.mapSize.set(2048, 2048);
    Object.assign(key.shadow.camera, {
        left: -spread,
        right: spread,
        top: spread,
        bottom: -spread,
        near: 1,
        far: 44,
    });
    key.shadow.bias = -0.0006;
    key.shadow.normalBias = 0.03;
    key.shadow.radius = 5;
    S.add(key, key.target);
    const f = new T.Mesh(new T.PlaneGeometry(140, 140), new T.ShadowMaterial({ color: shadow, opacity: op }));
    f.rotation.x = -Math.PI / 2;
    f.position.y = FLOOR;
    f.receiveShadow = true;
    S.add(f);
    return {
        S,
        key,
        sun: (x, y, z, tx = 0, tz = 0) => {
            key.position.set(x, y, z);
            key.target.position.set(tx, 0, tz);
            key.target.updateMatrixWorld();
        },
    };
}
let sx = 0,
    sy = 0,
    look;
function cam(tg, yaw, el, d, ox = 0, oy = 0, fov = 30) {
    const y = yaw + sx * 0.08,
        e = Math.max(0.01, el - sy * 0.05);
    C.fov = fov;
    C.aspect = W / H;
    look.set(...tg);
    C.position.set(
        look.x - Math.sin(y) * Math.cos(e) * d,
        look.y + Math.sin(e) * d,
        look.z + Math.cos(y) * Math.cos(e) * d,
    );
    C.lookAt(look);
    C.setViewOffset(W, H, -ox * W, oy * H, W, H);
    C.updateProjectionMatrix();
    C.updateMatrixWorld();
}
const at = (K, p) => {
    let i = 0;
    while (i < K.length - 2 && p > K[i + 1][0]) i++;
    const a = K[i],
        b = K[i + 1],
        t = clamp((p - a[0]) / (b[0] - a[0])),
        e = t * t * (3 - 2 * t);
    return a
        .slice(1)
        .map((x, j) => (Array.isArray(x) ? x.map((y, n) => mix(y, b[j + 1][n], e)) : mix(x, b[j + 1], e)));
};
const rise = (t, i = 0, s = 0.09) => (calm.matches ? 1 : 1 - Math.pow(1 - clamp((t - s * i) / 1), 3));
const wideK = (r = 1.6) => (small ? 1 : clamp(r / (W / H), 1, 1.55));

/* ---------- the streaks of light that go through the doors ---------- */
function beams(CNT, zEnd = -46) {
    const SEG = 26,
        geo = new T.InstancedBufferGeometry(),
        P = [],
        I = [];
    for (let i = 0; i <= SEG; i++) P.push(i / SEG, -1, 0, i / SEG, 1, 0);
    for (let i = 0; i < SEG; i++) {
        const a = i * 2;
        I.push(a, a + 1, a + 2, a + 1, a + 3, a + 2);
    }
    geo.setAttribute("position", new T.BufferAttribute(new Float32Array(P), 3));
    geo.setIndex(I);
    let q = 7;
    const rnd = () => (q = (q * 16807) % 2147483647) / 2147483647,
        A = new Float32Array(CNT * 4),
        B = new Float32Array(CNT * 4);
    for (let i = 0; i < CNT; i++) {
        A.set([rnd(), rnd(), rnd(), rnd()], i * 4);
        B.set([rnd(), rnd(), rnd(), i % 9 === 0 ? 1 : 0], i * 4);
    }
    geo.setAttribute("a", new T.InstancedBufferAttribute(A, 4));
    geo.setAttribute("b", new T.InstancedBufferAttribute(B, 4));
    geo.instanceCount = CNT;
    const m = new T.Mesh(
        geo,
        new T.ShaderMaterial({
            transparent: true,
            depthWrite: false,
            side: T.DoubleSide,
            blending: T.AdditiveBlending,
            uniforms: {
                t: { value: 0 },
                cut: { value: 0 },
                zc: { value: -99 },
                px: { value: 0.0012 },
                on: { value: 1 },
                z1: { value: zEnd },
            },
            vertexShader: `attribute vec4 a,b;uniform float t,cut,zc,px,z1;varying float v,w,no,ord;
  const float Z0=15.;
  vec3 path(float z){
    float k=smoothstep(.2,11.,z),ang=a.x*6.2831,rad=1.2+a.y*7.5;
    vec3 far=vec3(cos(ang)*rad*1.35,-1.3+abs(sin(ang))*rad*.75,z);
    far.x+=sin(z*.55+a.z*20.+t*.25)*1.1;far.y+=sin(z*.7+a.w*20.+t*.3)*.5;
    float lx=(floor(a.y*4.)-1.5)*.06,ly=-1.22+floor(a.z*11.)*.082;
    vec3 p=mix(vec3(lx,ly,z),far,k*k*(3.-2.*k));p.z=z;return p;
  }
  vec3 no3(float zz,vec3 hit){vec3 f=path(abs(zz)+.2);float kk=smoothstep(0.,9.,abs(zz));vec3 p=mix(hit,vec3(f.x,f.y,abs(zz)+.2),kk);if(zz<0.)p=hit+vec3(hit.x*1.4,.5+hit.y*.4,1.6)*(-zz)*.8;return p;}
  void main(){
    float sp=.030+.03*b.x,head=fract(t*sp+b.y),len=.035+.05*b.z,s=head-position.x*len;
    float z=mix(Z0,z1,s);vec3 p=path(z),p2=path(z-.12);no=b.w;v=1.-position.x;
    if(b.w>.5){float an=.4+a.x*2.4;vec3 hit=vec3(cos(an)*.95,sin(an)*.95,.24);p=no3(z,hit);p2=no3(z-.1,hit);v*=z<0.?smoothstep(-2.6,0.,z):1.;}
    ord=smoothstep(1.5,-.5,z);if(z<zc+1.)v*=1.-cut;
    vec4 m=modelViewMatrix*vec4(p,1.),m2=modelViewMatrix*vec4(p2,1.);vec2 d=normalize(m2.xy/-m2.z-m.xy/-m.z+vec2(1e-5));
    float wd=max(.011,px*-m.z)*(.6+.9*b.z);m.xy+=vec2(-d.y,d.x)*position.y*wd;
    w=position.y;v*=smoothstep(1.5,4.5,-m.z)*smoothstep(44.,18.,-m.z);v*=smoothstep(0.,.03,head)*step(0.,s);
    gl_Position=projectionMatrix*m;}`,
            fragmentShader: `varying float v,w,no,ord;uniform float on;void main(){vec3 c=mix(vec3(1.,.62,.72),vec3(1.,.93,.92),ord);c=mix(c,vec3(1.,.2,.36),no);float e=1.-w*w;gl_FragColor=vec4(c,v*v*e*(.55+.35*ord)*on);}`,
        }),
    );
    m.frustumCulled = false;
    return m;
}

/* ---------- home: the row of doors, then their fall ---------- */
const worlds = {
    home() {
        const w = world("#84193C", "#24040F", 0.5, 3.1, ["#FFF1EC", "#A03A5C", 1.1]),
            N = 14,
            GAP = 3,
            CUT = 4,
            names = [
                "",
                tr("09:02 ouvre srv-paie", "09:02 opens payroll"),
                "09:04 sudo -i",
                tr("09:11 export paie.csv", "09:11 export pay.csv"),
                "09:12 rm audit.log",
                tr("09:14 quitte srv-paie", "09:14 leaves payroll"),
            ];
        const D = [];
        for (let i = 0; i < N; i++) {
            const d = door(names[i] || "");
            d.g.position.z = -i * GAP;
            w.S.add(d.g);
            d.halo = halo(w.S, 0, -i * GAP + 0.5);
            D.push(d);
        }
        const b = beams(innerWidth < 820 ? 260 : 520);
        b.material.uniforms.zc.value = -CUT * GAP;
        w.S.add(b);
        const KD = [
            [0, [0, 0.1, 0], 0.27, 0.045, 9.4, 0.255, 0.0],
            [0.1, [0, 0.1, 0], 0.22, 0.05, 9.6, 0.24, 0.0],
            [0.24, [0, 0.1, -1], 0, 0.05, 11.2, 0, -0.02],
            [0.38, [0, 0, -6], -0.86, 0.13, 15, 0, -0.125],
            [0.58, [0, 0, -9.6], -0.92, 0.13, 15, 0, -0.125],
            [0.76, [0, -0.3, -15], -0.95, 0.2, 16, 0.02, -0.13],
            [1, [0, -0.4, -18], -0.8, 0.27, 17.4, 0.02, -0.12],
        ];
        const KM = [
            [0, [0, 0.1, 0], 0.42, 0.05, 12, 0, 0.2],
            [0.1, [0, 0.1, 0], 0.34, 0.05, 12, 0, 0.2],
            [0.24, [0, 0.1, -1], 0, 0.05, 13.4, 0, 0.02],
            [0.38, [0, 0, -5], -0.8, 0.14, 16, 0, -0.06],
            [0.58, [0, 0, -10.5], -0.86, 0.14, 16, 0, -0.06],
            [0.76, [0, -0.3, -15], -0.8, 0.22, 18, 0, -0.06],
            [1, [0, -0.4, -18], -0.66, 0.3, 19, 0, -0.06],
        ];
        const pitch = $(".pitch");
        return {
            S: w.S,
            frame(p, t) {
                if (small) {
                    const av = Math.max(120, pitch.offsetTop - 74),
                        q = (H * 3.5) / (av * 2 * Math.tan(Math.PI / 12));
                    for (const i of [0, 1]) {
                        KM[i][4] = Math.max(11, q);
                        KM[i][6] = 0.5 - (70 + av / 2) / H;
                    }
                }
                const K = at(small ? KM : KD, p);
                K[3] *= wideK();
                if (!small && p < 0.24) K[4] += clamp((1320 - W) / 3600, 0, 0.075);
                cam(...K);
                w.S.fog.near = K[3] * 0.95;
                w.S.fog.far = K[3] * 0.95 + 28;
                w.sun(-5 + C.position.x * 0.8 + sx * 3, 8.5, K[0][2] + 7, 0, K[0][2] - 3);
                const lift = ss(0.645, 0.735, p);
                D.forEach((d, i) => {
                    const up = rise(t, i, 0.07);
                    let ly = (up - 1) * 3.6,
                        lx = 0,
                        ry = 0,
                        bad = 0;
                    if (i === CUT) {
                        ly += lift * lift * 8;
                        ry = lift * 0.7;
                        bad = ss(0.61, 0.65, p);
                    }
                    if (i > CUT) {
                        const f = clamp((p - 0.745 - (i - CUT) * 0.0135) / 0.08);
                        lx = -f * f * (1 + 0.06 * Math.sin(f * Math.PI)) * (i === N - 1 ? 1.57 : 1.455);
                        bad = ss(0, 0.4, f);
                    }
                    d.g.position.y = FLOOR + ly;
                    d.g.rotation.set(lx, ry, 0);
                    const off = i >= CUT ? lift : 0;
                    d.body.color.setRGB(mix(1, 0.06, bad), mix(0.93, 0.016, bad), mix(0.89, 0.026, bad));
                    d.lamp.emissiveIntensity =
                        (1 + 0.4 * Math.max(0, Math.sin(t * 2.2 - i * 0.7))) * (1 - off);
                    d.lamp.color.setRGB(mix(0.9, 0.12, off), mix(0.366, 0.02, off), mix(0.497, 0.04, off));
                    d.halo.material.opacity = 0.85 * up * (1 - off);
                });
                const u = b.material.uniforms;
                u.t.value = t + 40;
                u.cut.value = ss(0.64, 0.7, p);
                u.on.value = clamp(t / 1.2);
            },
        };
    },

    /* ---------- security: a door in six layers, put together ---------- */
    security() {
        const w = world("#EADDD9", "#6E1532", 0.26, 2.1, ["#FFFFFF", "#E3C4CC", 1.15], 9),
            L = [],
            S = w.S,
            all = new T.Group();
        S.add(all);
        const lay = () => {
            const g = new T.Group();
            all.add(g);
            L.push(g);
            return (geo, m, x = 0, y = 0, z = 0, sh = true) => {
                const e = new T.Mesh(geo, m);
                e.position.set(x, y, z);
                e.castShadow = sh;
                e.receiveShadow = true;
                g.add(e);
                return e;
            };
        };
        const ink = ceramic("#241619", { roughness: 0.3 }),
            bone = ceramic("#FFFAF7"),
            bx = ceramic(BX, { roughness: 0.3 }),
            lamp = ceramic("#F4A3BB", { emissive: "#FF5C8A", emissiveIntensity: 0.9 }),
            steel = ceramic("#C9B5B0", { metalness: 0.65, roughness: 0.28 }),
            glass = new T.MeshPhysicalMaterial({
                color: "#F0C3D0",
                transparent: true,
                opacity: 0.42,
                roughness: 0.08,
                clearcoat: 1,
                side: T.DoubleSide,
            });
        let a = lay();
        a(G.lip, lamp, 0, 0, 0); // 1 the grant
        a = lay();
        for (let i = 0; i < 30; i++) {
            const q = (i / 30) * Math.PI * 2,
                h = 0.12 + (0.17 * Math.abs(Math.sin(i * 2.7) + Math.sin(i * 1.3))) / 2;
            a(
                new T.CapsuleGeometry(0.045, h, 4, 10),
                bx,
                Math.cos(q) * 1.02,
                Math.sin(q) * 1.02,
                0,
            ).rotation.z = q + Math.PI / 2;
        } // 2 the seals
        a = lay();
        a(G.thin, ink); // 3 the cryptography
        a = lay();
        a(G.frame, steel); // 4 the scope
        a = lay();
        a(G.thin, glass, 0, 0, 0, false); // 5 the readable code
        a = lay();
        a(G.thin, bone);
        a(G.arc, bx, 0, 0.02, 0.05, false);
        for (const s of [1, -1]) a(G.cap, bx, s * Math.sin(G.gap), 0.02 - Math.cos(G.gap), 0.05, false); // 6 the front
        const end = [0, -0.02, -0.09, -0.03, 0.04, 0.13],
            far = [1.5, -3.3, -2, -0.7, 0.55, 2.9];
        return {
            S,
            frame(p, t) {
                const K = at(
                    small
                        ? [
                              [0, [0, 0, -0.4], -0.6, 0.18, 24, 0, -0.12],
                              [0.2, [0, 0, -0.4], -0.66, 0.16, 22, 0, -0.16],
                              [0.88, [0, 0, 0], -0.5, 0.1, 18, 0, -0.15],
                              [1, [0, 0, 0], -0.36, 0.08, 16.5, 0, -0.12],
                          ]
                        : [
                              [0, [0, 0, -0.4], -0.66, 0.17, 14.4, 0.25, -0.01],
                              [0.2, [0, 0, -0.4], -0.7, 0.14, 13.8, 0.25, 0],
                              [0.88, [0, 0, 0], -0.5, 0.09, 10.4, 0.24, 0],
                              [1, [0, 0, 0], -0.36, 0.07, 10, 0.24, 0],
                          ],
                    p,
                );
                K[3] *= wideK();
                cam(...K);
                S.fog.near = 20;
                S.fog.far = 60;
                w.sun(5, 8, 7);
                L.forEach((g, i) => {
                    const s = 0.13 + i * 0.125,
                        k = ss(s, s + 0.1, p),
                        act = ss(s - 0.03, s + 0.02, p) * (1 - ss(s + 0.1, s + 0.14, p)),
                        up = rise(t, i, 0.12);
                    g.position.set(
                        0,
                        (1 - up) * -1 + (1 - k) * (0.12 * Math.sin(t * 0.9 + i * 1.7)) + act * 0.0,
                        mix(far[i], end[i], k),
                    );
                    g.rotation.z = (1 - k) * (i === 1 ? t * 0.12 : 0) + (i === 1 ? k * 2.1 : 0);
                    g.rotation.y = (1 - k) * 0.1 * Math.sin(t * 0.5 + i);
                });
                lamp.emissiveIntensity = 0.7 + ss(0.86, 0.95, p) * (1.1 + 0.4 * Math.sin(t * 2.4));
                glass.opacity = 0.42;
            },
        };
    },

    /* ---------- state: one door per requirement, lit when it is proven ---------- */
    state() {
        const w = world("#1B0E13", "#000000", 0.6, 1.5, ["#F7DCE2", "#2A0F18", 0.55], 13),
            S = w.S,
            F = JSON.parse($("#requirements").textContent),
            D = [];
        let sel = 0;
        F.forEach((f, i) => {
            const d = door(f.engraved, { size: f.engraved.length > 8 ? 96 : 118 });
            d.halo = halo(S, 0, 0, 3, 3);
            d.ok = f.proven;
            d.k = 0;
            S.add(d.g);
            D.push(d);
            d.g.traverse((o) => (o.userData.i = i));
        });
        const nm = $(".exname"),
            nt = $(".exnote"),
            pl = $(".expill"),
            ct = $(".excount");
        const show = (i) => {
            sel = (i + F.length) % F.length;
            const f = F[sel];
            nm.textContent = f.name;
            nt.textContent = f.missing || tr("Rien à signaler.", "Nothing to report.");
            pl.textContent = f.label;
            pl.className = "pill expill " + (f.proven ? "ok" : "wait");
            ct.textContent = `${sel + 1} ${tr("sur", "of")} ${F.length}`;
            wake();
        };
        $("#exprev").onclick = () => show(sel - 1);
        $("#exnext").onclick = () => show(sel + 1);
        show(1);
        const ray = new T.Raycaster(),
            v = new T.Vector2();
        const pick = (e) => {
            const r = cv.getBoundingClientRect();
            v.set(((e.clientX - r.left) / r.width) * 2 - 1, (-(e.clientY - r.top) / r.height) * 2 + 1);
            ray.setFromCamera(v, C);
            const h = ray.intersectObjects(
                D.map((d) => d.g),
                true,
            )[0];
            return h ? h.object.userData.i : -1;
        };
        let hov = 0;
        return {
            S,
            move(e) {
                if (e.pointerType !== "mouse" || e.target.closest("button,a")) return;
                const i = pick(e);
                cv.parentNode.style.cursor = i >= 0 ? "pointer" : "";
                if (i >= 0 && i !== hov) {
                    hov = i;
                    show(i);
                }
            },
            tap(e) {
                const i = pick(e);
                if (i >= 0) show(i);
            },
            frame(_p, t, dt) {
                const c = small ? 6 : 8;
                cam(
                    [0, small ? 2.6 : 2.5, -3],
                    0,
                    small ? 0.2 : 0.15,
                    small ? 71 : 40 * wideK(1.6),
                    0,
                    small ? -0.01 : 0.0,
                );
                S.fog.near = small ? 78 : 42;
                S.fog.far = 130;
                w.sun(-7 + sx * 4, 11, 9, 0, -4);
                D.forEach((d, i) => {
                    const row = Math.floor(i / c),
                        col = (i % c) - (c - 1) / 2,
                        up = rise(t, i, 0.08),
                        x = col * (small ? 2.75 : 3.05),
                        z = -row * 4.6 - Math.abs(col) * -0.42;
                    d.k += ((i === sel ? 1 : 0) - d.k) * (calm.matches ? 1 : 1 - Math.exp(-dt * 9));
                    const lx = x * (1 + row * 0.05),
                        ly = row * (small ? 2.5 : 2.6);
                    d.g.position.set(lx, FLOOR + ly + (up - 1) * 4 + d.k * 0.28, z + d.k * 1.1);
                    d.g.rotation.y = -col * 0.09 + (d.ok ? 0 : 0.5) * (1 - d.k * 0.55);
                    const b = d.ok ? 1 : 0.42;
                    d.body.color.setRGB(b * (1 + 0.1 * d.k), 0.93 * b * 0.98, 0.89 * b);
                    d.lamp.emissiveIntensity = d.ok ? 1.1 + 0.3 * Math.sin(t * 1.8 + i) + d.k : 0.02;
                    d.lamp.color.set(d.ok ? "#F4A3BB" : "#3A1A26");
                    d.halo.position.set(lx, FLOOR + ly + 0.006, z + 0.7 + d.k * 1.1);
                    d.halo.material.opacity = d.ok ? up * (0.7 + 0.3 * d.k) : 0;
                });
            },
        };
    },

    /* ---------- understand: the tangle, then the door ---------- */
    understand() {
        const w = world("#EBCBD4", "#6E1532", 0.3, 2.1, ["#FFFFFF", "#E0A9B8", 1.1], 12),
            S = w.S,
            n = 5,
            X = 6.2,
            ps = [],
            sv = [];
        const mI = ceramic(BX),
            mB = ceramic("#2A1A1F"),
            mL = ceramic("#F4A3BB", { emissive: "#FF5C8A", emissiveIntensity: 0.8 });
        for (let i = 0; i < n; i++) {
            const z = (i - (n - 1) / 2) * 2.5;
            const g = new T.Group(),
                b = new T.Mesh(new T.CapsuleGeometry(0.36, 0.62, 8, 22), mI),
                h = new T.Mesh(new T.SphereGeometry(0.3, 26, 20), ceramic("#FFF3EE"));
            b.position.y = 0.66;
            h.position.y = 1.62;
            g.add(b, h);
            g.position.set(-X, FLOOR, z);
            S.add(g);
            ps.push(g);
            const s = new T.Group();
            for (let k = 0; k < 3; k++) {
                const m = new T.Mesh(
                    G.rack ||
                        (G.rack = (() => {
                            const g = new T.ExtrudeGeometry(plate(1.5, 0, 0.5, 0.1), {
                                depth: 1.1,
                                bevelEnabled: true,
                                bevelSize: 0.03,
                                bevelThickness: 0.03,
                                bevelSegments: 3,
                            });
                            g.translate(0, 0, -0.55);
                            g.rotateY(-Math.PI / 2);
                            return g;
                        })()),
                    mB,
                );
                m.position.y = 0.04 + k * 0.6;
                s.add(m);
                const l = new T.Mesh(new T.CapsuleGeometry(0.04, 0.2, 4, 8), mL);
                l.rotation.x = Math.PI / 2;
                l.position.set(-0.6, 0.29 + k * 0.6, 0.4);
                s.add(l);
            }
            s.position.set(X, FLOOR, z);
            S.add(s);
            sv.push(s);
        }
        S.traverse((o) => {
            if (o.isMesh && o.material.isMeshPhysicalMaterial) {
                o.castShadow = o.receiveShadow = true;
            }
        });
        const d = door("");
        d.g.rotation.y = -Math.PI / 2;
        S.add(d.g);
        // links: ribbons from a person to a machine
        const SEG = 60,
            P = [],
            I = [],
            A = [],
            geo = new T.InstancedBufferGeometry();
        for (let i = 0; i <= SEG; i++) P.push(i / SEG, -1, 0, i / SEG, 1, 0);
        for (let i = 0; i < SEG; i++) {
            const a = i * 2;
            I.push(a, a + 1, a + 2, a + 1, a + 3, a + 2);
        }
        for (let i = 0; i < n; i++)
            for (let j = 0; j < n; j++)
                A.push((i - 2) * 2.5, (j - 2) * 2.5, ((i * 5 + j * 3) % 25) / 25, ((i * 7 + j * 11) % 5) / 5);
        geo.setAttribute("position", new T.BufferAttribute(new Float32Array(P), 3));
        geo.setIndex(I);
        geo.setAttribute("a", new T.InstancedBufferAttribute(new Float32Array(A), 4));
        geo.instanceCount = n * n;
        const lk = new T.Mesh(
            geo,
            new T.ShaderMaterial({
                transparent: true,
                depthWrite: false,
                side: T.DoubleSide,
                uniforms: { t: { value: 0 }, g: { value: 0 }, px: { value: 0.0016 }, on: { value: 1 } },
                vertexShader: `attribute vec4 a;uniform float t,g,px;varying float u,w,s;
   vec3 path(float x){float X=6.;vec3 p=vec3(mix(-X,X,x),0.,0.);float q=smoothstep(0.,1.,x);
     vec3 c=p;c.z=mix(a.x,a.y,q)+sin(x*3.1416)*sin(a.z*40.+x*9.+t*.4)*1.3;c.y=-.35+sin(x*3.1416)*(.4+a.w*2.6+.35*sin(t*.6+a.z*30.));
     float k=smoothstep(.0,.44,x)*(1.-smoothstep(.56,1.,x));vec3 o=p;o.z=mix(x<.5?a.x:a.y,(a.w-.4)*.16,k);o.y=mix(-.35,-1.15+a.z*.72,k);
     return mix(c,o,g);}
   void main(){u=position.x;w=position.y;s=a.z;vec4 m=modelViewMatrix*vec4(path(u),1.),m2=modelViewMatrix*vec4(path(u+.01),1.);vec2 d=normalize(m2.xy/-m2.z-m.xy/-m.z+vec2(1e-6));m.xy+=vec2(-d.y,d.x)*w*max(.02,px*-m.z);gl_Position=projectionMatrix*m;}`,
                fragmentShader: `varying float u,w,s;uniform float t,on;void main(){float h=fract(t*.16+s*7.),k=smoothstep(.16,0.,abs(u-h));vec3 c=mix(vec3(.55,.114,.25),vec3(.88,.28,.44),k);gl_FragColor=vec4(c,(.42+.58*k)*(1.-w*w*w*w)*on*smoothstep(0.,.04,u)*smoothstep(1.,.96,u));}`,
            }),
        );
        lk.frustumCulled = false;
        S.add(lk);
        return {
            S,
            frame(p, t) {
                const g = ss(0.42, 0.66, p),
                    drop = ss(0.36, 0.52, p);
                const K = at(
                    small
                        ? [
                              [0, [0, -0.3, 0], 1.3, 0.42, 45, 0, -0.12],
                              [0.35, [0, -0.2, 0], 1.2, 0.5, 46, 0, -0.12],
                              [0.7, [0, -0.2, 0], 1.3, 0.36, 40, 0, -0.12],
                              [1, [0, -0.2, 0], 1.36, 0.3, 38, 0, -0.12],
                          ]
                        : [
                              [0, [0, -0.3, 0], 0.24, 0.2, 23, 0, -0.17],
                              [0.35, [0, -0.2, 0], -0.1, 0.27, 22, 0, -0.16],
                              [0.7, [0, -0.2, 0], 0.5, 0.2, 20, 0, -0.14],
                              [1, [0, -0.2, 0], 0.6, 0.18, 20.5, 0, -0.13],
                          ],
                    p,
                );
                K[3] *= wideK(1.7);
                cam(...K);
                S.fog.near = small ? 78 : 42;
                S.fog.far = 130;
                S.fog.near = small ? 60 : 28;
                S.fog.far = 110;
                w.sun(-5, 10, 8);
                d.g.position.y = FLOOR + (1 - drop) * 11;
                d.lamp.emissiveIntensity = 0.5 + g * (1 + 0.4 * Math.sin(t * 2.6));
                d.g.visible = drop > 0.001;
                ps.forEach((q, i) => {
                    const r = rise(t, i);
                    q.position.y = FLOOR + (r - 1) * 3 + 0.05 * Math.sin(t * 1.4 + i * 1.9) * r;
                    q.scale.y = 1;
                });
                sv.forEach((q, i) => (q.position.y = FLOOR + (rise(t, i + 3) - 1) * 3));
                const u = lk.material.uniforms;
                u.t.value = t;
                u.g.value = g;
                u.on.value = clamp((t - 0.6) / 1.2);
                if (calm.matches) u.on.value = 1;
            },
        };
    },

    /* ---------- documentation: four doors, one per need ---------- */
    docs() {
        const w = world("#8C1D40", "#24040F", 0.5, 2.3, undefined, 12),
            S = w.S,
            secs = $$(".roles section"),
            names = [
                tr("Essayer", "Try"),
                tr("Installer", "Install"),
                tr("Utiliser", "Use"),
                tr("Auditer", "Audit"),
            ],
            D = names.map((n, i) => {
                const d = door(n, { size: 92 });
                d.k = 0;
                d.halo = halo(S, 0, 0, 2.6, 2.6);
                S.add(d.g);
                d.g.traverse((o) => (o.userData.i = i));
                return d;
            });
        let hov = -1;
        secs.forEach((s, i) => {
            s.onpointerenter = () => {
                hov = i;
            };
            s.onpointerleave = () => {
                hov = -1;
            };
            s.addEventListener("focusin", () => {
                hov = i;
                wake();
            });
        });
        const ray = new T.Raycaster(),
            v = new T.Vector2(),
            pick = (e) => {
                const r = cv.getBoundingClientRect();
                v.set(((e.clientX - r.left) / r.width) * 2 - 1, (-(e.clientY - r.top) / r.height) * 2 + 1);
                ray.setFromCamera(v, C);
                const h = ray.intersectObjects(
                    D.map((d) => d.g),
                    true,
                )[0];
                return h ? h.object.userData.i : -1;
            };
        return {
            S,
            move(e) {
                if (e.pointerType !== "mouse") return;
                hov = e.target.closest("input,a,.res") ? -1 : pick(e);
                cv.parentNode.style.cursor = hov >= 0 ? "pointer" : "";
            },
            tap(e) {
                if (e.target.closest("input,a,label,.res")) return;
                const i = pick(e);
                if (i >= 0)
                    secs[i].scrollIntoView({ behavior: calm.matches ? "auto" : "smooth", block: "center" });
            },
            frame(_p, t, dt) {
                const d = small ? 17 : 15,
                    vis = 2 * d * Math.tan(Math.PI / 12),
                    per = vis / H,
                    host = cv.getBoundingClientRect();
                // the doors stand on the bottom of the stage
                const s = small ? 0.62 : clamp(W / 1500, 0.62, 0.98),
                    cy = FLOOR + vis * 0.5 - (small ? 0.5 : 0.62);
                sy *= 0.6;
                cam([0, cy, 0], 0, 0.03, d);
                S.fog.near = 40;
                S.fog.far = 80;
                w.sun(-6 + sx * 5, 9, 9);
                D.forEach((o, i) => {
                    const r = secs[i].getBoundingClientRect(),
                        cx =
                            innerWidth <= 1100
                                ? ((i + 0.5) / 4) * W
                                : Math.min(r.left - host.left + (s * WID) / 2 / per, r.right - host.left),
                        x = (cx - W / 2) * per;
                    o.k += ((i === hov ? 1 : 0) - o.k) * (calm.matches ? 1 : 1 - Math.exp(-dt * 8));
                    const up = rise(t, i, 0.13);
                    o.g.scale.setScalar(s);
                    o.g.position.set(x, FLOOR + (up - 1) * 4, o.k * 0.7);
                    o.g.rotation.y = 0.34 - o.k * 0.34 + 0.03 * Math.sin(t * 0.8 + i);
                    o.lamp.emissiveIntensity = 0.55 + o.k * 1.6 + 0.2 * Math.sin(t * 2 + i);
                    o.halo.position.set(x, FLOOR + 0.006, 0.7 + o.k * 0.7);
                    o.halo.material.opacity = up * (0.45 + 0.55 * o.k);
                });
            },
        };
    },

    /* ---------- page of the documentation: the verification, played ---------- */
    verify() {
        const w = world("#1B0E13", "#000000", 0.6, 1.7, ["#F7DCE2", "#2A0F18", 0.6], 12),
            S = w.S,
            N = 7,
            D = [];
        for (let i = 0; i < N; i++) {
            const d = door("", {});
            d.g.position.x = (i - 3) * 2.7;
            d.g.rotation.y = 0.7;
            d.halo = halo(S, (i - 3) * 2.7, 0.5, 2.4, 2.4);
            S.add(d.g);
            D.push(d);
        }
        let mode = 0,
            t0 = 0,
            T0 = true;
        const out = $(".simout"),
            bs = $$(".simb"),
            msg = [
                [
                    tr(
                        "Chaîne intacte, couverte par une tête signée.",
                        "Chain intact, covered by a signed head.",
                    ),
                    tr("Code de sortie 0", "Exit code 0"),
                    "ok",
                ],
                [
                    tr(
                        "Chaînage rompu au cinquième événement : AUD-E007.",
                        "Chain broken at the fifth event: AUD-E007.",
                    ),
                    tr("Code de sortie 1", "Exit code 1"),
                    "ko",
                ],
                [
                    tr(
                        "La chaîne s’arrête avant une tête conservée ailleurs : AUD-E013.",
                        "The chain stops before a head kept elsewhere: AUD-E013.",
                    ),
                    tr("Code de sortie 1", "Exit code 1"),
                    "ko",
                ],
            ];
        let said = -1;
        const say = (k) => {
            if (said === k) return;
            said = k;
            const m = msg[mode];
            out.className = "simout " + (k ? m[2] : "");
            $("strong", out).textContent = k ? m[0] : tr("Vérification en cours", "Checking");
            $("span", out).textContent = k
                ? m[1]
                : tr(
                      "Chaque événement est comparé au précédent.",
                      "Each event is compared with the previous one.",
                  );
        };
        bs.forEach(
            (b, i) =>
                (b.onclick = () => {
                    mode = i;
                    T0 = true;
                    said = -1;
                    bs.forEach((c, j) => c.setAttribute("aria-pressed", j === i));
                    wake();
                }),
        );
        return {
            S,
            frame(_p, t) {
                if (T0) {
                    t0 = t;
                    T0 = false;
                }
                const q = calm.matches ? 99 : (t - t0 - 0.5) / 0.26,
                    stop = mode === 1 ? 4 : mode === 2 ? 5 : N;
                cam(
                    [small ? -0.6 : 0, 0.1, 0],
                    0,
                    0.13,
                    small ? 28 : 14.2 * wideK(3.1),
                    0,
                    -0.02,
                    small ? 24 : 26,
                );
                S.fog.near = 30;
                S.fog.far = 60;
                w.sun(-5, 9, 9);
                say(q > stop + 0.6 ? 1 : 0);
                D.forEach((d, i) => {
                    const on = clamp(q - i),
                        gone = mode === 2 && i >= 5,
                        f = mode === 1 && i >= 4 ? clamp((q - 4.4 - (i - 4) * 0.5) / 1.5) : 0;
                    let y = 0;
                    d.g.rotation.order = "YXZ";
                    d.g.rotation.x = -f * f * 1.4;
                    d.g.visible = !(gone && q > 5.4);
                    if (gone) y = -clamp(q - 4.4) * 3.6;
                    d.g.position.y = FLOOR + y;
                    const bad = f > 0 || (mode === 1 && i >= 4 && q > 4);
                    d.body.color.setRGB(
                        bad ? 0.1 : mix(0.34, 1, on),
                        bad ? 0.03 : mix(0.28, 0.93, on),
                        bad ? 0.045 : mix(0.28, 0.89, on),
                    );
                    d.lamp.emissiveIntensity = i < stop ? on * 1.3 : 0;
                    d.lamp.color.set(on > 0 && i < stop ? "#F4A3BB" : "#3A1A26");
                    d.halo.material.opacity = i < stop ? on * 0.8 : 0;
                });
            },
        };
    },
};

/* ---------- engine ---------- */
let cur = null,
    host = null,
    sect = null,
    raf = 0,
    last = 0,
    now = 0,
    pos = 0,
    mx = 0,
    my = 0,
    slow = 0,
    seen = 0,
    beats = [];
const prog = () =>
    calm.matches || !sect
        ? 0
        : clamp(-sect.getBoundingClientRect().top / Math.max(1, sect.offsetHeight - host.offsetHeight));
function size() {
    if (!host) return;
    const r = host.getBoundingClientRect();
    if (!r.width) return;
    W = r.width;
    H = r.height;
    small = innerWidth <= 820;
    R.setPixelRatio(Math.min(devicePixelRatio || 1, small ? 1.75 : 2) * [1, 0.72, 0.5][ratio]);
    R.setSize(W, H, false);
}
function texts(p) {
    beats.forEach((b) => {
        const a = +b.dataset.a,
            z = +b.dataset.z,
            o = (a <= 0 ? 1 : ss(a, a + 0.035, p)) * (z >= 1 ? 1 : 1 - ss(z - 0.035, z, p));
        b.style.opacity = o;
        b.style.visibility = o < 0.01 ? "hidden" : "visible";
        b.style.transform = `translate3d(0,${a > 0 && p < a + 0.035 ? (1 - o) * 36 : -(1 - o) * 36}px,0)`;
    });
}
function draw(p, t, dt = 0.016) {
    cur.frame(p, t, dt);
    R.render(cur.S, C);
    if (!calm.matches) texts(p);
}
function enter() {
    host = $(".stage[data-world]");
    if (!host || !worlds[host.dataset.world]) return;
    sect = host.closest(".world");
    beats = $$(".beat", host);
    host.prepend(cv);
    cur = worlds[host.dataset.world]();
    pos = prog();
    ro.observe(host);
    size();
    wake();
}
function frame(ts) {
    raf = 0;
    if (!cur) return;
    const b = host.getBoundingClientRect();
    if (!b.width || b.bottom < 0 || b.top > innerHeight || document.hidden) {
        last = 0;
        return;
    }
    const dt = last ? Math.min(0.05, (ts - last) / 1000) : 0.016;
    last = ts;
    now += dt;
    // modest machine: lower the definition rather than the smoothness
    if (++seen > 20) {
        slow = Math.max(0, slow + (dt > 0.024 ? 1 : -0.5));
        if (slow > 30 && ratio < 2) {
            ratio++;
            slow = 0;
            seen = 0;
            size();
        }
    }
    const k = 1 - Math.exp(-dt * 7);
    pos += (prog() - pos) * k;
    if (Math.abs(prog() - pos) < 0.0004) pos = prog();
    sx += (mx - sx) * k * 0.5;
    sy += (my - sy) * k * 0.5;
    draw(pos, now, dt);
    if (!calm.matches) raf = requestAnimationFrame(frame);
}
function wake() {
    if (!raf && cur && !window.__hold) raf = requestAnimationFrame(frame);
}
const ro = new ResizeObserver(() => {
    size();
    wake();
});
try {
    cv = document.createElement("canvas");
    cv.className = "gl";
    cv.setAttribute("aria-hidden", "true");
    R = new T.WebGLRenderer({
        canvas: cv,
        antialias: true,
        alpha: true,
        powerPreference: "high-performance",
    });
    R.toneMapping = T.NoToneMapping;
    R.shadowMap.enabled = true;
    R.shadowMap.type = T.PCFShadowMap;
    C = new T.PerspectiveCamera(30, 1, 0.1, 120);
    look = new T.Vector3();
    geos();
    const e = new T.Scene();
    e.background = new T.Color("#3A0A1B");
    const panel = (c, i, w, h, x, y, z) => {
        const m = new T.Mesh(
            new T.PlaneGeometry(w, h),
            new T.MeshBasicMaterial({ color: new T.Color(c).multiplyScalar(i), side: T.DoubleSide }),
        );
        m.position.set(x, y, z);
        m.lookAt(0, 0, 0);
        e.add(m);
    };
    panel("#FFF6F0", 5, 6, 3, -4, 7, 3);
    panel("#FF9DBB", 3.2, 2, 8, 8, 1, -2);
    panel("#FFFFFF", 2.6, 1.2, 7, -8, 1, 2);
    panel("#8C1D40", 2, 14, 14, 0, -7, 0);
    env = new T.PMREMGenerator(R).fromScene(e, 0.03).texture;
    addEventListener("scroll", wake, { passive: true });
    document.addEventListener("visibilitychange", wake);
    calm.addEventListener("change", wake);
    addEventListener(
        "pointermove",
        (e) => {
            if (e.pointerType === "mouse") {
                mx = (e.clientX / innerWidth) * 2 - 1;
                my = (e.clientY / innerHeight) * 2 - 1;
            }
            if (cur?.move && host.contains(e.target)) cur.move(e);
        },
        { passive: true },
    );
    addEventListener("click", (e) => {
        if (cur?.tap && host.contains(e.target) && !e.target.closest("button")) cur.tap(e);
    });
    // lets the tests and the script of the shared pictures draw one exact frame
    window.__scene = {
        draw: (p, t) => {
            window.__hold = true;
            cancelAnimationFrame(raf);
            size();
            draw(p, t, 9);
        },
    };
    enter();
} catch (err) {
    document.documentElement.classList.add("flat");
    console.warn("no 3D scene", err);
}
