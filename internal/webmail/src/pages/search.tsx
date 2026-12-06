import { useState, useEffect, useRef, useCallback, useMemo } from "react"
import { useNavigate, useSearchParams } from "react-router-dom"
import {
  Search,
  Mail,
  X,
  Clock,
  ArrowRight,
  SlidersHorizontal,
  Paperclip,
  Star,
} from "lucide-react"
import { cn } from "@/lib/utils"
import { useI18n } from "@/hooks/useI18n"
import { slugLabel, useUserFolders } from "@/hooks/useFolderLabels"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Checkbox } from "@/components/ui/checkbox"
import { Badge } from "@/components/ui/badge"
import { Skeleton } from "@/components/ui/skeleton"
import API, { Category, UserFolder } from "@/utils/api"
import { getCookie, setCookie, deleteCookie } from "@/utils/cookies"
import {
  SearchFilterState,
  buildQueryFromFilters,
  countActiveFilters,
  emptySearchFilterState,
  formatSearchBytes,
  parseQueryToFilters,
  splitHighlightSegments,
} from "@/utils/kql"

interface SearchEmail {
  id: string
  from: string
  fromEmail: string
  subject: string
  preview: string
  snippet?: string
  highlightTerms?: string[]
  labels?: string[]
  hasAttachments?: boolean
  starred?: boolean
  size?: number
  date: string
  folder: string
  read: boolean
}

const RECENT_SEARCHES_COOKIE = "hermex_recent_searches"
const MAX_RECENT_SEARCHES = 5

const KQL_HINTS = [
  "from:",
  "to:",
  "subject:",
  "category:",
  "in:all",
  "has:attachment",
  "after:",
  "larger:",
  "attachment:",
]

const resultSkeletons = (
  <div className="space-y-4">
    {[1, 2, 3].map((i) => (
      <div key={i} className="flex items-start gap-4 p-4 rounded-lg border">
        <Skeleton className="h-4 w-4" />
        <div className="flex-1 space-y-2">
          <Skeleton className="h-4 w-64" />
          <Skeleton className="h-3 w-full" />
        </div>
      </div>
    ))}
  </div>
)

function buildFolderKQLPath(folder: UserFolder, all: UserFolder[]): string {
  const names = [folder.name]
  let parentID = folder.parent
  const seen = new Set<string>([folder.id])
  while (parentID && !seen.has(parentID)) {
    seen.add(parentID)
    const p = all.find((f) => f.id === parentID)
    if (!p) break
    names.unshift(p.name)
    parentID = p.parent
  }
  return names.join("/")
}

export function HighlightedText({ text, terms }: { text: string; terms: string[] }) {
  const segs = useMemo(() => splitHighlightSegments(text, terms), [text, terms])
  return (
    <>
      {segs.map((seg, i) =>
        seg.match ? (
          <mark
            key={`${i}-${seg.text}`}
            className="bg-yellow-200/75 dark:bg-yellow-500/35 text-inherit rounded px-0.5"
          >
            {seg.text}
          </mark>
        ) : (
          <span key={`${i}-${seg.text}`}>{seg.text}</span>
        ),
      )}
    </>
  )
}

function RecentSearches({
  terms,
  onClear,
  onSelect,
}: {
  terms: string[]
  onClear: () => void
  onSelect: (term: string) => void
}) {
  const { t } = useI18n()
  if (terms.length === 0) return null
  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <h4 className="text-sm font-medium text-muted-foreground flex items-center gap-2">
          <Clock className="h-4 w-4" />
          {t("search.recentSearches")}
        </h4>
        <Button variant="ghost" size="sm" onClick={onClear} className="text-xs">
          {t("search.clear")}
        </Button>
      </div>
      <div className="space-y-1">
        {terms.map((term) => (
          <Button
            key={term}
            variant="ghost"
            className="w-full justify-start text-muted-foreground hover:text-foreground"
            onClick={() => onSelect(term)}
          >
            <ArrowRight className="h-4 w-4 mr-2" />
            {term}
          </Button>
        ))}
      </div>
    </div>
  )
}

function SearchIntro(props: { terms: string[]; onClear: () => void; onSelect: (term: string) => void }) {
  const { t } = useI18n()
  return (
    <div className="space-y-6">
      <div className="flex flex-col items-center justify-center py-16 text-center">
        <div className="rounded-full bg-primary/10 p-6">
          <Search className="h-12 w-12 text-primary" />
        </div>
        <h3 className="mt-6 text-xl font-semibold">{t("search.title")}</h3>
        <p className="mt-2 text-muted-foreground max-w-md">{t("search.subtitle")}</p>
      </div>
      <RecentSearches {...props} />
    </div>
  )
}

function NoResults({ query, onClear }: { query: string; onClear: () => void }) {
  const { t } = useI18n()
  return (
    <div className="flex flex-col items-center justify-center py-16 text-center">
      <div className="rounded-full bg-muted p-4">
        <Mail className="h-8 w-8 text-muted-foreground" />
      </div>
      <h3 className="mt-4 text-lg font-semibold">{t("common.noResults")}</h3>
      <p className="text-sm text-muted-foreground mt-1">
        {t("search.noResultsFor", { query })}
        <br />
        {t("search.tryDifferentKeywords")}
      </p>
      <Button variant="link" className="mt-4" onClick={onClear}>
        {t("search.clearSearch")}
      </Button>
    </div>
  )
}

function CategoryPills({ labels, colorMap }: { labels?: string[]; colorMap: Map<string, string> }) {
  if (!labels || labels.length === 0) return null
  return (
    <>
      {labels.map((label) => {
        const color = colorMap.get(label.toLowerCase()) || "#3b82f6"
        return (
          <span
            key={label}
            className="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[10px] font-medium"
            style={{ borderColor: color }}
          >
            <span className="h-1.5 w-1.5 rounded-full shrink-0" style={{ backgroundColor: color }} />
            {label}
          </span>
        )
      })}
    </>
  )
}

function ResultRow({
  email,
  folderName,
  colorMap,
}: {
  email: SearchEmail
  folderName: string
  colorMap: Map<string, string>
}) {
  const navigate = useNavigate()
  const terms = email.highlightTerms ?? []
  const displaySnippet = email.snippet || email.preview
  return (
    <div
      className={cn(
        "flex items-start gap-3 p-4 cursor-pointer transition-colors hover:bg-accent/50",
        !email.read && "bg-accent/10",
      )}
      onClick={() => navigate(`/email/${email.id}`)}
    >
      <Checkbox className="mt-1" />
      <div className="flex-1 min-w-0">
        <div className="flex flex-wrap items-center gap-2">
          {!email.read && <span className="h-2 w-2 rounded-full bg-primary shrink-0" />}
          <span className="font-medium">{email.from}</span>
          <Badge variant="outline" className="text-[10px]">
            {folderName}
          </Badge>
          <CategoryPills labels={email.labels} colorMap={colorMap} />
          {email.starred && <Star className="h-3.5 w-3.5 text-yellow-500 fill-yellow-500 shrink-0" />}
          {email.hasAttachments && <Paperclip className="h-3.5 w-3.5 text-muted-foreground shrink-0" />}
          {typeof email.size === "number" && email.size > 0 && (
            <span className="text-[11px] text-muted-foreground ml-auto">{formatSearchBytes(email.size)}</span>
          )}
        </div>
        <div className="text-sm mt-0.5">
          <span className="font-medium">
            <HighlightedText text={email.subject} terms={terms} />
          </span>
          {displaySnippet && (
            <span className="text-muted-foreground">
              {" - "}
              <HighlightedText text={displaySnippet} terms={terms} />
            </span>
          )}
        </div>
        <div className="text-xs text-muted-foreground mt-1">{email.date}</div>
      </div>
    </div>
  )
}

function ResultList({
  query,
  results,
  totalResults,
  truncated,
  colorMap,
}: {
  query: string
  results: SearchEmail[]
  totalResults: number
  truncated: boolean
  colorMap: Map<string, string>
}) {
  const { t } = useI18n()
  const userFolders = useUserFolders()
  const countKey = totalResults === 1 ? "search.resultCount" : "search.resultCountPlural"
  return (
    <div className="space-y-2">
      <div className="text-sm text-muted-foreground px-2">
        {t(countKey, { count: String(totalResults), query })}
        {truncated && <span className="ml-1">{t("search.resultsTruncated")}</span>}
      </div>
      <div className="rounded-lg border bg-card divide-y">
        {results.map((email) => (
          <ResultRow
            key={email.id}
            email={email}
            folderName={slugLabel(email.folder, userFolders, t)}
            colorMap={colorMap}
          />
        ))}
      </div>
    </div>
  )
}

function FilterPanelField({
  label,
  value,
  placeholder,
  type = "text",
  onChange,
}: {
  label: string
  value: string
  placeholder?: string
  type?: string
  onChange: (val: string) => void
}) {
  return (
    <label className="space-y-1 text-xs">
      <span className="font-medium text-muted-foreground block">{label}</span>
      <Input
        type={type}
        value={value}
        placeholder={placeholder}
        className="h-8 text-sm"
        onChange={(e) => onChange(e.target.value)}
      />
    </label>
  )
}

function FilterSelectField({
  label,
  value,
  onChange,
  children,
}: {
  label: string
  value: string
  onChange: (val: string) => void
  children: React.ReactNode
}) {
  return (
    <label className="space-y-1 text-xs">
      <span className="font-medium text-muted-foreground block">{label}</span>
      <select
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-8 w-full rounded-md border border-input bg-background px-2 text-sm"
      >
        {children}
      </select>
    </label>
  )
}

function AdvancedFilterPanel({
  filters,
  categories,
  userFolders,
  onUpdate,
  onReset,
}: {
  filters: SearchFilterState
  categories: Category[]
  userFolders: UserFolder[]
  onUpdate: (patch: Partial<SearchFilterState>) => void
  onReset: () => void
}) {
  const { t } = useI18n()
  return (
    <div className="rounded-lg border bg-card p-4 space-y-3" data-testid="advanced-search-filters">
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        <FilterPanelField
          label={t("search.filterFrom")}
          value={filters.from}
          placeholder={t("search.filterFromPlaceholder")}
          onChange={(from) => onUpdate({ from })}
        />
        <FilterPanelField
          label={t("search.filterTo")}
          value={filters.to}
          placeholder={t("search.filterToPlaceholder")}
          onChange={(to) => onUpdate({ to })}
        />
        <FilterPanelField
          label={t("search.filterSubject")}
          value={filters.subject}
          placeholder={t("search.filterSubjectPlaceholder")}
          onChange={(subject) => onUpdate({ subject })}
        />
        <FilterPanelField
          label={t("search.filterBody")}
          value={filters.body}
          placeholder={t("search.filterBodyPlaceholder")}
          onChange={(body) => onUpdate({ body })}
        />
        <FilterSelectField
          label={t("search.filterCategory")}
          value={filters.category}
          onChange={(category) => onUpdate({ category })}
        >
          <option value="">{t("search.filterCategoryAll")}</option>
          {categories.map((cat) => (
            <option key={cat.name} value={cat.name}>
              {cat.name}
            </option>
          ))}
        </FilterSelectField>
        <FilterSelectField
          label={t("search.filterFolder")}
          value={filters.folder}
          onChange={(folder) => onUpdate({ folder })}
        >
          <option value="">{t("search.filterFolderDefault")}</option>
          <option value="all">{t("search.filterFolderAll")}</option>
          <option value="inbox">{slugLabel("inbox", userFolders, t)}</option>
          <option value="sent">{slugLabel("sent", userFolders, t)}</option>
          <option value="drafts">{slugLabel("drafts", userFolders, t)}</option>
          <option value="archive">{slugLabel("archive", userFolders, t)}</option>
          <option value="snoozed">{slugLabel("snoozed", userFolders, t)}</option>
          <option value="spam">{slugLabel("spam", userFolders, t)}</option>
          <option value="trash">{slugLabel("trash", userFolders, t)}</option>
          {userFolders.map((uf) => {
            const path = buildFolderKQLPath(uf, userFolders)
            return (
              <option key={uf.id} value={path}>
                {path}
              </option>
            )
          })}
        </FilterSelectField>
        <FilterPanelField
          label={t("search.filterAfter")}
          type="date"
          value={filters.after}
          onChange={(after) => onUpdate({ after })}
        />
        <FilterPanelField
          label={t("search.filterBefore")}
          type="date"
          value={filters.before}
          onChange={(before) => onUpdate({ before })}
        />
        <FilterPanelField
          label={t("search.filterLarger")}
          value={filters.larger}
          placeholder={t("search.filterSizePlaceholder")}
          onChange={(larger) => onUpdate({ larger })}
        />
        <FilterPanelField
          label={t("search.filterSmaller")}
          value={filters.smaller}
          placeholder={t("search.filterSizePlaceholder")}
          onChange={(smaller) => onUpdate({ smaller })}
        />
        <FilterPanelField
          label={t("search.filterAttachment")}
          value={filters.attachment}
          placeholder={t("search.filterAttachmentPlaceholder")}
          onChange={(attachment) => onUpdate({ attachment })}
        />
      </div>
      <div className="flex flex-wrap items-center gap-4 pt-1 border-t text-xs">
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <Checkbox
            checked={filters.hasAttachment}
            onCheckedChange={(v) => onUpdate({ hasAttachment: v === true })}
          />
          <span>{t("search.filterHasAttachment")}</span>
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <Checkbox
            checked={filters.unreadOnly}
            onCheckedChange={(v) => onUpdate({ unreadOnly: v === true })}
          />
          <span>{t("search.filterUnreadOnly")}</span>
        </label>
        <label className="inline-flex items-center gap-2 cursor-pointer">
          <Checkbox
            checked={filters.starredOnly}
            onCheckedChange={(v) => onUpdate({ starredOnly: v === true })}
          />
          <span>{t("search.filterStarredOnly")}</span>
        </label>
        <Button type="button" variant="ghost" size="sm" onClick={onReset} className="ml-auto text-xs h-7">
          {t("search.clearFilters")}
        </Button>
      </div>
    </div>
  )
}

function SearchBody({
  loading,
  hasSearched,
  query,
  results,
  totalResults,
  truncated,
  colorMap,
  recentSearches,
  onClear,
  onClearRecent,
  onRecentSearch,
}: {
  loading: boolean
  hasSearched: boolean
  query: string
  results: SearchEmail[]
  totalResults: number
  truncated: boolean
  colorMap: Map<string, string>
  recentSearches: string[]
  onClear: () => void
  onClearRecent: () => void
  onRecentSearch: (term: string) => void
}) {
  if (loading) return resultSkeletons
  if (!hasSearched) {
    return <SearchIntro terms={recentSearches} onClear={onClearRecent} onSelect={onRecentSearch} />
  }
  if (results.length === 0) return <NoResults query={query} onClear={onClear} />
  return (
    <ResultList
      query={query}
      results={results}
      totalResults={totalResults}
      truncated={truncated}
      colorMap={colorMap}
    />
  )
}

export function SearchPage() {
  const { t } = useI18n()
  const [searchParams] = useSearchParams()
  const initialQ = searchParams.get("q") || ""
  const [query, setQuery] = useState(initialQ)
  const [showFilters, setShowFilters] = useState(false)
  const [loading, setLoading] = useState(false)
  const [hasSearched, setHasSearched] = useState(false)
  const [results, setResults] = useState<SearchEmail[]>([])
  const [totalResults, setTotalResults] = useState(0)
  const [truncated, setTruncated] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [recentSearches, setRecentSearches] = useState<string[]>([])
  const [categories, setCategories] = useState<Category[]>([])
  const userFolders = useUserFolders()
  const inputRef = useRef<HTMLInputElement>(null)

  const filters = useMemo(() => parseQueryToFilters(query), [query])
  const activeFilterCount = useMemo(() => countActiveFilters(filters), [filters])
  const colorMap = useMemo(() => {
    const m = new Map<string, string>()
    for (const c of categories) {
      m.set(c.name.toLowerCase(), c.color)
    }
    return m
  }, [categories])

  useEffect(() => {
    API.getCategories()
      .then((res) => setCategories(res.categories ?? []))
      .catch(() => setCategories([]))
  }, [])

  useEffect(() => {
    const saved = getCookie(RECENT_SEARCHES_COOKIE)
    if (saved) {
      try {
        setRecentSearches(JSON.parse(saved))
      } catch {
        setRecentSearches([])
      }
    }
  }, [])

  const saveRecentSearch = useCallback((term: string) => {
    if (!term.trim()) return
    setRecentSearches((prev) => {
      const filtered = prev.filter((s) => s.toLowerCase() !== term.toLowerCase())
      const updated = [term, ...filtered].slice(0, MAX_RECENT_SEARCHES)
      setCookie(RECENT_SEARCHES_COOKIE, JSON.stringify(updated))
      return updated
    })
  }, [])

  const clearRecentSearches = useCallback(() => {
    setRecentSearches([])
    deleteCookie(RECENT_SEARCHES_COOKIE)
  }, [])

  const performSearch = useCallback(
    async (searchQuery: string) => {
      if (!searchQuery.trim()) return
      setLoading(true)
      setError(null)
      setHasSearched(true)
      try {
        const response = await API.search(searchQuery)
        if (response.emails) {
          const mapped: SearchEmail[] = response.emails.map((email) => ({
            id: email.id,
            from: email.fromName || email.from,
            fromEmail: email.from,
            subject: email.subject,
            preview: email.preview || email.body?.substring(0, 100) || "",
            snippet: email.snippet,
            highlightTerms: email.highlightTerms,
            labels: email.labels,
            hasAttachments: email.hasAttachments,
            starred: email.starred,
            size: email.size,
            date: email.date,
            folder: email.folder,
            read: email.read,
          }))
          setResults(mapped)
          setTotalResults(response.total || mapped.length)
          setTruncated(response.truncated === true)
          saveRecentSearch(searchQuery)
        } else {
          setResults([])
          setTotalResults(0)
          setTruncated(false)
        }
      } catch (err) {
        console.error("Search error:", err)
        setError(t("search.searchFailed"))
        setResults([])
        setTotalResults(0)
      } finally {
        setLoading(false)
      }
    },
    [saveRecentSearch, t],
  )

  useEffect(() => {
    const q = searchParams.get("q")
    if (q) {
      setQuery(q)
      void performSearch(q)
    }
  }, [searchParams, performSearch])

  useEffect(() => {
    inputRef.current?.focus()
  }, [])

  const handleSearch = (e?: React.FormEvent) => {
    e?.preventDefault()
    if (!query.trim()) return
    void performSearch(query)
  }

  const handleClear = () => {
    setQuery("")
    setHasSearched(false)
    setResults([])
    setError(null)
    inputRef.current?.focus()
  }

  const handleRecentSearch = (term: string) => {
    setQuery(term)
    void performSearch(term)
  }

  const handleUpdateFilters = (patch: Partial<SearchFilterState>) => {
    setQuery(buildQueryFromFilters({ ...filters, ...patch }))
  }

  const handleResetFilters = () => {
    setQuery(buildQueryFromFilters({ ...emptySearchFilterState(), freeText: filters.freeText }))
  }

  const handleInsertOperator = (op: string) => {
    setQuery((prev) => {
      const trimmed = prev.trimEnd()
      return trimmed ? `${trimmed} ${op}` : op
    })
    inputRef.current?.focus()
  }

  return (
    <div className="space-y-4">
      <div className="space-y-2">
        <form onSubmit={handleSearch} className="flex gap-2">
          <div className="relative flex-1">
            <Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              ref={inputRef}
              className="pl-9 pr-10"
              placeholder={t("search.placeholder")}
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            {query && (
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className="absolute right-1 top-1/2 -translate-y-1/2 h-7 w-7"
                onClick={handleClear}
              >
                <X className="h-4 w-4" />
              </Button>
            )}
          </div>
          <Button
            type="button"
            variant="outline"
            aria-expanded={showFilters}
            onClick={() => setShowFilters((v) => !v)}
          >
            <SlidersHorizontal className="h-4 w-4 mr-1.5" />
            {t("search.filters")}
            {activeFilterCount > 0 && (
              <Badge variant="secondary" className="ml-1.5 px-1.5 py-0 text-[10px]">
                {activeFilterCount}
              </Badge>
            )}
          </Button>
          <Button type="submit" disabled={loading || !query.trim()}>
            {loading ? t("search.searching") : t("common.search")}
          </Button>
        </form>

        <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          <span>{t("search.operatorsLabel")}</span>
          {KQL_HINTS.map((hint) => (
            <button
              key={hint}
              type="button"
              onClick={() => handleInsertOperator(hint)}
              className="rounded border bg-muted/50 px-1.5 py-0.5 font-mono text-[11px] hover:bg-accent hover:text-foreground transition-colors"
            >
              {hint}
            </button>
          ))}
        </div>

        {showFilters && (
          <AdvancedFilterPanel
            filters={filters}
            categories={categories}
            userFolders={userFolders}
            onUpdate={handleUpdateFilters}
            onReset={handleResetFilters}
          />
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-destructive/50 bg-destructive/10 p-4 text-destructive">
          {error}
        </div>
      )}

      <SearchBody
        loading={loading}
        hasSearched={hasSearched}
        query={query}
        results={results}
        totalResults={totalResults}
        truncated={truncated}
        colorMap={colorMap}
        recentSearches={recentSearches}
        onClear={handleClear}
        onClearRecent={clearRecentSearches}
        onRecentSearch={handleRecentSearch}
      />
    </div>
  )
}
