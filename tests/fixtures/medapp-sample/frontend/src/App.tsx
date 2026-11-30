import { useState } from 'react';
import { uploadWound } from './api';

export default function App() {
  const [resultHtml, setResultHtml] = useState('');
  async function onPick(file: File, token: string) {
    localStorage.setItem('accessToken', token);
    const r = await uploadWound(file);
    setResultHtml(r.summaryHtml);
  }
  return (
    <main>
      <h1>욕창 판정</h1>
      <div dangerouslySetInnerHTML={{ __html: resultHtml }} />
    </main>
  );
}
