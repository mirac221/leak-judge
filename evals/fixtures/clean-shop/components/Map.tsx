"use client";
const token = process.env.NEXT_PUBLIC_MAPBOX_TOKEN;
export function Map() { return <div data-token={token ? "set" : "missing"} />; }
