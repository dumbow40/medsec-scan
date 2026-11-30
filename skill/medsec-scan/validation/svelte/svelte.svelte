<!-- medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다. -->
<script>
  export let aiHtml;
  export let aiText;
</script>
<!-- ruleid: medsec.svelte.at-html -->
<div>{@html aiHtml}</div>
<!-- ok: medsec.svelte.at-html -->
<div>{aiText}</div>
