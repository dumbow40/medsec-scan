<!-- medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다. -->
<template>
  <div>
    <!-- ruleid: medsec.vue.v-html -->
    <div v-html="aiResultHtml"></div>
    <!-- ok: medsec.vue.v-html -->
    <div>{{ aiResultText }}</div>
  </div>
</template>
