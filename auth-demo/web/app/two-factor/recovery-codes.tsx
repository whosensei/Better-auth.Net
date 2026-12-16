export default function RecoveryCodes({ codes }: { codes: string[] }) {
  return <section className="recovery">
    <h1>Save recovery codes</h1>
    <p>Store these one-time codes somewhere safe. Download them before leaving this screen.</p>
    <ul>{codes.map(code => <li key={code}><code>{code}</code></li>)}</ul>
    <a href={"data:text/plain;charset=utf-8," + encodeURIComponent(codes.join("\n"))}
      download="studio-recovery-codes.txt">Download codes</a>
    <button className="primary" onClick={() => location.reload()}>I saved my codes</button>
  </section>;
}
