// Line icons, drawn on a 24 x 24 grid.
// The shapes come from the Lucide icon set (ISC licence, see vendor/lucide-LICENSE.txt).

const path = (d) => ["path", { d }];
const circle = (cx, cy, r) => ["circle", { cx, cy, r }];
const rect = (x, y, width, height, rx) => ["rect", { x, y, width, height, rx }];

export const ICONS = {
  dashboard: [rect(3, 3, 7, 9, 1), rect(14, 3, 7, 5, 1), rect(14, 12, 7, 9, 1), rect(3, 16, 7, 5, 1)],
  plus: [path("M5 12h14"), path("M12 5v14")],
  history: [circle(12, 12, 9), path("M12 7v5l3 2")],
  report: [
    path("M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"),
    path("M14 2v4a2 2 0 0 0 2 2h4"),
    path("M10 9H8"),
    path("M16 13H8"),
    path("M16 17H8"),
  ],
  file: [path("M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z"), path("M14 2v4a2 2 0 0 0 2 2h4")],
  pipeline: [rect(3, 3, 8, 8, 2), path("M7 11v4a2 2 0 0 0 2 2h4"), rect(13, 13, 8, 8, 2)],
  prompt: [rect(3, 3, 18, 18, 2), path("m7 11 2-2-2-2"), path("M11 13h4")],
  evaluation: [path("M22 12h-4l-3 9L9 3l-3 9H2")],
  flag: [path("M4 15s1-1 4-1 5 2 8 2 4-1 4-1V3s-1 1-4 1-5-2-8-2-4 1-4 1z"), path("M4 22v-7")],
  settings: [
    path("M21 4h-7"),
    path("M10 4H3"),
    path("M21 12h-9"),
    path("M8 12H3"),
    path("M21 20h-5"),
    path("M12 20H3"),
    path("M14 2v4"),
    path("M8 10v4"),
    path("M16 18v4"),
  ],
  signout: [path("M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"), path("m16 17 5-5-5-5"), path("M21 12H9")],
  sun: [
    circle(12, 12, 4),
    path("M12 2v2"),
    path("M12 20v2"),
    path("m4.93 4.93 1.41 1.41"),
    path("m17.66 17.66 1.41 1.41"),
    path("M2 12h2"),
    path("M20 12h2"),
    path("m6.34 17.66-1.41 1.41"),
    path("m19.07 4.93-1.41 1.41"),
  ],
  moon: [path("M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z")],
  upload: [path("M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"), path("m17 8-5-5-5 5"), path("M12 3v12")],
  download: [path("M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"), path("m7 10 5 5 5-5"), path("M12 15V3")],
  check: [path("M20 6 9 17l-5-5")],
  copy: [rect(8, 8, 14, 14, 2), path("M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2")],
  alert: [
    path("m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"),
    path("M12 9v4"),
    path("M12 17h.01"),
  ],
  info: [circle(12, 12, 10), path("M12 16v-4"), path("M12 8h.01")],
  close: [path("M18 6 6 18"), path("m6 6 12 12")],
  search: [circle(11, 11, 8), path("m21 21-4.3-4.3")],
  eye: [path("M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"), circle(12, 12, 3)],
  external: [path("M15 3h6v6"), path("M10 14 21 3"), path("M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6")],
  thumbUp: [
    path("M7 10v12"),
    path("M15 5.88 14 10h5.83a2 2 0 0 1 1.92 2.56l-2.33 8A2 2 0 0 1 17.5 22H4a2 2 0 0 1-2-2v-8a2 2 0 0 1 2-2h2.76a2 2 0 0 0 1.79-1.11L12 2a3.13 3.13 0 0 1 3 3.88Z"),
  ],
  thumbDown: [
    path("M17 14V2"),
    path("M9 18.12 10 14H4.17a2 2 0 0 1-1.92-2.56l2.33-8A2 2 0 0 1 6.5 2H20a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-2.76a2 2 0 0 0-1.79 1.11L12 22a3.13 3.13 0 0 1-3-3.88Z"),
  ],
  bolt: [path("M13 2 3 14h9l-1 8 10-10h-9l1-8z")],
  inbox: [
    path("M22 12h-6l-2 3h-4l-2-3H2"),
    path("M5.45 5.11 2 12v6a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2v-6l-3.45-6.89A2 2 0 0 0 16.76 4H7.24a2 2 0 0 0-1.79 1.11z"),
  ],
  shield: [
    path("M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"),
    path("m9 12 2 2 4-4"),
  ],
};
