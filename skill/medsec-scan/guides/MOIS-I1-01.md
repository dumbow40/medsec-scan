# 1-1 SQL 삽입

## 무엇이 문제인가
요청 값을 SQL 문자열에 이어 붙이면, 공격자가 값 안에 SQL 구문을 넣어 쿼리 의미를 바꿀 수 있습니다.

## 공격 시나리오
환자 조회 API `GET /patients?name=` 에 `' OR '1'='1` 을 넣으면 전체 환자 목록이 반환됩니다. `; DROP TABLE` 같은 구문으로 데이터를 지우거나, `UNION SELECT` 로 다른 테이블(계정·비밀번호 해시)을 빼낼 수 있습니다.

## 조치 방법
1. ORM 의 일반 조회 API(`findMany`, `where`)를 우선 사용합니다.
2. 원시 SQL 이 꼭 필요하면 **바인딩 변수**를 씁니다. Prisma 는 태그드 템플릿 `$queryRaw\`...${값}\`` 이 자동으로 바인딩합니다.
3. `$queryRawUnsafe`, `$executeRawUnsafe`, `Prisma.raw()` 에는 요청 값을 넣지 않습니다.
4. 정렬 컬럼·테이블명처럼 바인딩할 수 없는 부분은 허용 목록(allowlist)으로만 고릅니다.

## 취약한 코드 → 안전한 코드
```ts
// 취약: 문자열 연결
const rows = await this.prisma.$queryRawUnsafe(
  `SELECT * FROM "Patient" WHERE name = '${name}'`);

// 안전: 태그드 템플릿(자동 바인딩)
const rows = await this.prisma.$queryRaw`
  SELECT * FROM "Patient" WHERE name = ${name}`;

// 안전: 정렬 컬럼은 허용 목록으로
const SORTABLE = { created: 'createdAt', name: 'name' } as const;
const orderBy = { [SORTABLE[sort] ?? 'createdAt']: 'desc' };
```
```python
# Python(DB-API): 자리표시자 사용
cur.execute("SELECT * FROM patient WHERE name = %s", (name,))
```

## 조치 확인
수정 후 재진단(`medsec-scan run --domains sast`)에서 같은 발견 ID 가 나오지 않는지 확인합니다.

## 참고
- CWE-89: https://cwe.mitre.org/data/definitions/89.html
- 행정안전부·KISA 「소프트웨어 보안약점 진단가이드」(2021) 입력데이터 검증 및 표현, KISA 「JavaScript 시큐어코딩 가이드」(2022)
- Prisma 원시 쿼리: https://www.prisma.io/docs/orm/prisma-client/using-raw-sql/raw-queries
