/** Fixed, read-only introspection query. Keep byte-for-byte identical in planner and network gate. */
export const GRAPHQL_INTROSPECTION_BODY = JSON.stringify({
  query: 'query ACULYXReadOnlyIntrospection { __schema { queryType { name } mutationType { name } types { kind name fields { name args { name type { kind name ofType { kind name ofType { kind name } } } } type { kind name ofType { kind name ofType { kind name } } } } } } }',
});

export const GRAPHQL_INTROSPECTION_OPERATION = 'graphql-introspection' as const;
