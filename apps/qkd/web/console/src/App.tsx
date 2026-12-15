const pages = [
  ["/", "Overview"],
  ["/devices", "Devices"],
  ["/nodes", "Nodes"],
  ["/kmes", "KMEs"],
  ["/links", "Links"],
  ["/saes", "SAEs"],
  ["/topology", "Topology"],
  ["/states", "States"],
  ["/status", "Status"],
  ["/server", "Server"],
  ["/factory", "Factory"]
] as const;

type LinkStatus = {
  name: string;
  enc: "active" | "expired" | "none";
  standby: "ready" | "empty";
  stored_key_count: number;
  node?: string;
  peer?: string;
};

type Inventory = {
  listen: string;
  switch_seconds: number;
  devices: { id: string; address: string; port: number; public_key: string }[];
  nodes: { id: string; device_id: string; kme_id: string; address: string; port: number }[];
  kmes: { id: string; address: string; port: number; members: string[] }[];
  links: { name: string; sae_id: string; peer_sae_id: string; node_id: string; peer_node_id: string }[];
  operators: { id: string; public_key: string }[];
};

async function readJson<T>(path: string): Promise<T> {
  const response = await fetch(path);
  if (!response.ok) {
    throw new Error(String(response.status));
  }
  return response.json() as Promise<T>;
}

export function App() {
  return (
    <main>
      <h1>QKMS</h1>
      <nav>
        {pages.map(([href, name]) => (
          <a key={href} href={href}>
            {name}
          </a>
        ))}
      </nav>
      <section>
        <h2>Status</h2>
        <p>Enc active</p>
        <p>Standby ready</p>
        <p>stored_key_count</p>
      </section>
      <p>The production pages are served by the QKMS listener. This module names the same views and the same reads.</p>
    </main>
  );
}

export async function loadOperator(): Promise<{ inventory: Inventory; links: LinkStatus[] }> {
  const inventory = await readJson<Inventory>("/api/v1/inventory");
  const status = await readJson<{ links: LinkStatus[] }>("/api/v1/status");
  return { inventory, links: status.links };
}
