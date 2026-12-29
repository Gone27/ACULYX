// css-select 5 and cheerio-select 2 expect the node predicates that domutils
// used to re-export. Keep the updated traversal code and use the parser's
// own type guards until both build tools support domutils 4 directly.
export * from 'domutils';
export { hasChildren, isCDATA, isComment, isDocument, isTag, isText } from 'domhandler';
