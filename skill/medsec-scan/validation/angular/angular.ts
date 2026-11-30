// medsec 규칙 시험 코드 — 일부러 취약하게 작성한 코드이며 실행용이 아니다.
export class ResultComponent {
  constructor(private sanitizer: any) {}
  render(html: string) {
    // ruleid: medsec.angular.bypass-sanitizer
    return this.sanitizer.bypassSecurityTrustHtml(html);
  }
  renderStatic() {
    // ok: medsec.angular.bypass-sanitizer
    return this.sanitizer.bypassSecurityTrustHtml("<b>안내</b>");
  }
}
