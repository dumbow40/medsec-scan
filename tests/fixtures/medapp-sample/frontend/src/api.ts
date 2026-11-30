import axios from 'axios';

export async function uploadWound(file: File) {
  const key = import.meta.env.VITE_OPENAI_API_KEY;
  const form = new FormData();
  form.append('image', file);
  const res = await axios.post(import.meta.env.VITE_API_BASE_URL + '/wounds/image', form, {
    headers: { 'x-api-key': key },
  });
  return res.data;
}
