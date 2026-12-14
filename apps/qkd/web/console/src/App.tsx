const pages = [
  "Devices",
  "Nodes",
  "KMEs",
  "Links",
  "SAEs",
  "Topology",
  "States",
  "Status",
  "Server",
  "Factory"
];

export function App() {
  return (
    <main>
      <h1>QKMS</h1>
      <nav>
        {pages.map((name) => (
          <span key={name}>{name}</span>
        ))}
      </nav>
    </main>
  );
}
