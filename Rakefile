# frozen_string_literal: true

require "rake/testtask"

Rake::TestTask.new(:test) do |t|
  t.libs << "lib" << "test"
  t.test_files = FileList["test/**/test_*.rb"]
  t.warning = false
end

namespace :test do
  Rake::TestTask.new(:unit) do |t|
    t.libs << "lib" << "test"
    t.test_files = FileList["test/unit/test_*.rb"]
  end

  Rake::TestTask.new(:functional) do |t|
    t.libs << "lib" << "test"
    t.test_files = FileList["test/functional/test_*.rb"]
  end
end

task default: :test

desc "Write docs/fault-matrix.md from Datalink::ICMP::Fault"
task :fault_matrix do
  $LOAD_PATH.unshift File.expand_path("lib", __dir__)
  require "datalink"
  File.write("docs/fault-matrix.md", Datalink::ICMP::Fault.matrix)
  puts "docs/fault-matrix.md: #{Datalink::ICMP::Fault.entries.size} rows"
end
