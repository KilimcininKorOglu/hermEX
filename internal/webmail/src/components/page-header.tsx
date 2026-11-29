import type { ReactNode } from "react"
import type { LucideIcon } from "lucide-react"
import { cn } from "@/lib/utils"

interface PageHeaderProps {
  icon?: LucideIcon
  iconClassName?: string
  title: string
  badge?: ReactNode
  actions?: ReactNode
  className?: string
}

// PageHeader standardizes page titles, icons, and right-aligned action bars
// across all webmail views.
export function PageHeader({
  icon: Icon,
  iconClassName,
  title,
  badge,
  actions,
  className,
}: PageHeaderProps) {
  return (
    <div className={cn("flex flex-wrap items-center justify-between gap-4", className)}>
      <div className="flex items-center gap-2.5 min-w-0">
        {Icon && <Icon className={cn("h-6 w-6 shrink-0 text-primary", iconClassName)} />}
        <h1 className="text-2xl font-semibold tracking-tight truncate">{title}</h1>
        {badge}
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </div>
  )
}
