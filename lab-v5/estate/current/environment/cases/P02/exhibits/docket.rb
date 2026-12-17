def access(item, edition, acts, today)
  scope = acts.select { |a| a[:item] == item && a[:edition] == edition && a[:date] <= today && a[:signed] }
  final = scope.max_by { |a| a[:seq] }
  return :review unless final
  return :closed unless final[:state] == "open" && final[:approved_by].uniq.length >= 2
  return :reading_room unless final[:copies]
  :certified_copy
end
